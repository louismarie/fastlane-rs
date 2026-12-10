use crate::apk_signature::{verify_apk_manifest_file, ApkIntegritySeverity};
use crate::axml::parse_axml_manifest;
use crate::bplist::parse_plist_bytes;
use crate::ci_helpers::{
    format_ci_annotations, format_gitlab_code_quality_json, AnnotationSeverity, CiAnnotation,
    CiProvider,
};
use crate::deliver_preflight::{preflight_android_dir, preflight_ios_dir};
use crate::export_options::{parse_export_options_plist_file, ExportOptionsSeverity};
use crate::gradle::parse_gradle_config;
use crate::ios_preflight::{
    validate_appiconset_dir, validate_entitlements_against_profile, validate_ipa_preflight_file,
    EntitlementsVerifyOptions, IosPreflightSeverity, IpaPreflightOptions,
};
use crate::macho::{verify_ipa_dsym_match_files, DsymVerificationSeverity};
use crate::match_vault::{parse_mobileprovision, PlistValue};
use crate::parser::{
    load_fastfile_with_imports, parse_appfile, parse_deliverfile, parse_gymfile, parse_matchfile,
    parse_pluginfile, parse_scanfile, parse_snapfile, parse_supplyfile,
};
use crate::pb::{inspect_aab_protobuf_bytes, validate_aab_release, AabPreflightSeverity};
use crate::pbxproj::inspect_pbxproj;
use crate::privacy_manifest::{validate_privacy_manifest_file, PrivacyIssueSeverity};
use crate::redact::SecretRedactor;
use crate::x509::{parse_x509_auto, verify_signing_identity, SigningVerifyOptions};
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Minimum Android `targetSdk` level required by Google Play policy (warning threshold).
pub const DEFAULT_MIN_PLAY_TARGET_SDK: u32 = 34;

/// Number of seconds before certificate / profile expiry to emit an expiring-soon warning (30 days).
pub const EXPIRY_WARNING_WINDOW_SECS: i64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DoctorSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    Passed,
    Warning,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorDiagnostic {
    pub check: String,
    pub severity: DoctorSeverity,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorCheckResult {
    pub name: String,
    pub status: DoctorCheckStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub errors: usize,
    pub warnings: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorSummary {
    pub checks_run: usize,
    pub checks_passed: usize,
    pub checks_warned: usize,
    pub checks_failed: usize,
    pub checks_skipped: usize,
    pub error_count: usize,
    pub warning_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorReport {
    pub ok: bool,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheckResult>,
    pub diagnostics: Vec<DoctorDiagnostic>,
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub project_dir: PathBuf,
    pub now_unix: i64,
    pub fastfile: Option<PathBuf>,
    pub pbxproj: Option<PathBuf>,
    pub info_plist: Option<PathBuf>,
    pub privacy_manifest: Option<PathBuf>,
    pub export_options: Option<PathBuf>,
    pub gradle: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub profile: Option<PathBuf>,
    pub entitlements: Option<PathBuf>,
    pub app_icon: Option<PathBuf>,
    pub apk_or_aab: Option<PathBuf>,
    pub ipa: Option<PathBuf>,
    pub dsym_zip: Option<PathBuf>,
    pub ios_metadata: Option<PathBuf>,
    pub ios_screenshots: Option<PathBuf>,
    pub android_metadata: Option<PathBuf>,
    pub android_screenshots: Option<PathBuf>,
    pub bundle_id: Option<String>,
    pub team_id: Option<String>,
    pub min_target_sdk: u32,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            project_dir: PathBuf::from("."),
            now_unix: 1_735_689_600,
            fastfile: None,
            pbxproj: None,
            info_plist: None,
            privacy_manifest: None,
            export_options: None,
            gradle: None,
            cert: None,
            profile: None,
            entitlements: None,
            app_icon: None,
            apk_or_aab: None,
            ipa: None,
            dsym_zip: None,
            ios_metadata: None,
            ios_screenshots: None,
            android_metadata: None,
            android_screenshots: None,
            bundle_id: None,
            team_id: None,
            min_target_sdk: DEFAULT_MIN_PLAY_TARGET_SDK,
        }
    }
}

/// Run the full `fastlane-rs doctor` single-command CI preflight across Fastfile & `*file`
/// configs, `.pbxproj`, `Info.plist`, `PrivacyInfo.xcprivacy`, `ExportOptions.plist`,
/// `build.gradle`/`build.gradle.kts`, X.509 cert + `.mobileprovision`, APK/AAB `MANIFEST.MF`,
/// and `deliver`/`supply` metadata + screenshots.
///
/// All diagnostic messages are automatically scrubbed through `redactor`.
pub fn run_doctor(opts: &DoctorOptions, redactor: Option<&SecretRedactor>) -> DoctorReport {
    let default_red = SecretRedactor::new();
    let red = redactor.unwrap_or(&default_red);

    let mut checks: Vec<DoctorCheckResult> = Vec::new();
    let mut diagnostics: Vec<DoctorDiagnostic> = Vec::new();
    let root = &opts.project_dir;

    // 1. Fastfile & *file config ecosystem
    check_fastlane_configs(
        root,
        opts.fastfile.as_deref(),
        &mut checks,
        &mut diagnostics,
    );

    // 2. Xcode project.pbxproj
    let pbx_path = opts
        .pbxproj
        .clone()
        .or_else(|| discover_first_pbxproj(root));
    check_pbxproj(root, pbx_path.as_deref(), &mut checks, &mut diagnostics);

    // 3. Info.plist
    let plist_path = opts.info_plist.clone().or_else(|| {
        discover_first_existing(
            root,
            &["Info.plist", "ios/Info.plist", "ios/App/Info.plist"],
        )
    });
    check_info_plist(root, plist_path.as_deref(), &mut checks, &mut diagnostics);

    // 4. PrivacyInfo.xcprivacy
    let privacy_path = opts.privacy_manifest.clone().or_else(|| {
        discover_first_existing(
            root,
            &[
                "PrivacyInfo.xcprivacy",
                "ios/PrivacyInfo.xcprivacy",
                "ios/App/PrivacyInfo.xcprivacy",
            ],
        )
    });
    check_privacy_manifest(root, privacy_path.as_deref(), &mut checks, &mut diagnostics);

    // 5. ExportOptions.plist
    let export_opts_path = opts.export_options.clone().or_else(|| {
        discover_first_existing(
            root,
            &[
                "ExportOptions.plist",
                "fastlane/ExportOptions.plist",
                "ios/ExportOptions.plist",
            ],
        )
    });
    check_export_options(
        root,
        export_opts_path.as_deref(),
        &mut checks,
        &mut diagnostics,
    );

    // 6. Android build.gradle / build.gradle.kts
    let gradle_path = opts.gradle.clone().or_else(|| {
        discover_first_existing(
            root,
            &[
                "android/app/build.gradle.kts",
                "android/app/build.gradle",
                "app/build.gradle.kts",
                "app/build.gradle",
                "build.gradle.kts",
                "build.gradle",
            ],
        )
    });
    check_gradle(
        root,
        gradle_path.as_deref(),
        opts.min_target_sdk,
        &mut checks,
        &mut diagnostics,
    );

    // 7. X.509 Certificate + .mobileprovision signing identity
    check_signing_identity(root, opts, &mut checks, &mut diagnostics);

    // 8. Android APK/AAB MANIFEST.MF + AXML/Protobuf integrity OR iOS .ipa PlugIns/.appex ITMS preflight
    let mut ipa_for_dsym: Option<&Path> = opts.ipa.as_deref();
    if let Some(ref archive_path) = opts.apk_or_aab {
        let is_ipa = archive_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ipa"));
        if is_ipa {
            ipa_for_dsym = Some(archive_path.as_path());
            check_ipa_preflight(root, archive_path.as_path(), &mut checks, &mut diagnostics);
        } else {
            check_apk_manifest(
                root,
                Some(archive_path.as_path()),
                opts.min_target_sdk,
                &mut checks,
                &mut diagnostics,
            );
        }
    } else if opts.ipa.is_none() {
        checks.push(DoctorCheckResult {
            name: "apk_manifest".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no APK/AAB archive supplied".to_string(),
        });
    }

    if let Some(ref explicit_ipa) = opts.ipa {
        check_ipa_preflight(root, explicit_ipa.as_path(), &mut checks, &mut diagnostics);
    }

    if let (Some(ipa_path), Some(ref dsym_path)) = (ipa_for_dsym, &opts.dsym_zip) {
        check_dsym_match(
            root,
            ipa_path,
            dsym_path.as_path(),
            &mut checks,
            &mut diagnostics,
        );
    }

    // 9. iOS deliver metadata & screenshots
    let ios_meta = opts
        .ios_metadata
        .clone()
        .or_else(|| discover_existing_dir(root, &["fastlane/metadata"]));
    let ios_shots = opts
        .ios_screenshots
        .clone()
        .or_else(|| discover_existing_dir(root, &["fastlane/screenshots"]));
    check_ios_deliver(
        root,
        ios_meta.as_deref(),
        ios_shots.as_deref(),
        &mut checks,
        &mut diagnostics,
    );

    // 10. Android supply metadata & screenshots
    let android_meta = opts
        .android_metadata
        .clone()
        .or_else(|| discover_existing_dir(root, &["fastlane/metadata/android"]));
    let android_shots = opts.android_screenshots.clone().or_else(|| {
        // Android supply screenshots often live inside metadata/android/<locale>/images
        android_meta.clone()
    });
    check_android_supply(
        root,
        android_meta.as_deref(),
        android_shots.as_deref(),
        &mut checks,
        &mut diagnostics,
    );

    // 11. iOS AppIcon.appiconset validation (auto-discovered or explicit)
    let app_icon_dir = opts.app_icon.clone().or_else(|| {
        discover_existing_dir(
            root,
            &[
                "AppIcon.appiconset",
                "Assets.xcassets/AppIcon.appiconset",
                "ios/Assets.xcassets/AppIcon.appiconset",
                "ios/App/Assets.xcassets/AppIcon.appiconset",
            ],
        )
    });
    check_app_icon(root, app_icon_dir.as_deref(), &mut checks, &mut diagnostics);

    // 12. iOS .entitlements vs .mobileprovision deep validation
    check_entitlements(root, opts, &mut checks, &mut diagnostics);

    // Enforce global secret redaction on every diagnostic & check summary
    for d in &mut diagnostics {
        d.message = red.redact_str(&d.message);
        if let Some(ref f) = d.file {
            d.file = Some(red.redact_str(f));
        }
    }
    for c in &mut checks {
        c.summary = red.redact_str(&c.summary);
        if let Some(ref t) = c.target {
            c.target = Some(red.redact_str(t));
        }
    }

    let mut checks_run = 0usize;
    let mut checks_passed = 0usize;
    let mut checks_warned = 0usize;
    let mut checks_failed = 0usize;
    let mut checks_skipped = 0usize;
    for c in &checks {
        match c.status {
            DoctorCheckStatus::Passed => {
                checks_run += 1;
                checks_passed += 1;
            }
            DoctorCheckStatus::Warning => {
                checks_run += 1;
                checks_warned += 1;
            }
            DoctorCheckStatus::Failed => {
                checks_run += 1;
                checks_failed += 1;
            }
            DoctorCheckStatus::Skipped => {
                checks_skipped += 1;
            }
        }
    }

    let error_count = diagnostics
        .iter()
        .filter(|d| d.severity == DoctorSeverity::Error)
        .count();
    let warning_count = diagnostics
        .iter()
        .filter(|d| d.severity == DoctorSeverity::Warning)
        .count();

    DoctorReport {
        ok: error_count == 0,
        summary: DoctorSummary {
            checks_run,
            checks_passed,
            checks_warned,
            checks_failed,
            checks_skipped,
            error_count,
            warning_count,
        },
        checks,
        diagnostics,
    }
}

/// Convert `DoctorReport` diagnostics into native `CiAnnotation` items.
pub fn doctor_report_to_annotations(report: &DoctorReport) -> Vec<CiAnnotation> {
    report
        .diagnostics
        .iter()
        .map(|d| CiAnnotation {
            severity: match d.severity {
                DoctorSeverity::Error => AnnotationSeverity::Error,
                DoctorSeverity::Warning => AnnotationSeverity::Warning,
                DoctorSeverity::Info => AnnotationSeverity::Notice,
            },
            file: d.file.clone(),
            line: d.line,
            col: None,
            title: Some(format!("fastlane-rs doctor ({})", d.check)),
            code: Some(d.code.clone()),
            message: d.message.clone(),
        })
        .collect()
}

/// Format a `DoctorReport` as native CI annotations (GitHub Actions, GitLab CI, Bitrise, CircleCI)
/// with global secret redaction enforced.
pub fn format_doctor_annotations(
    report: &DoctorReport,
    provider: CiProvider,
    redactor: Option<&SecretRedactor>,
) -> String {
    let anns = doctor_report_to_annotations(report);
    format_ci_annotations(&anns, provider, redactor)
}

/// Format a `DoctorReport` as a GitLab CI Code Quality JSON report with global secret redaction.
pub fn format_doctor_gitlab_code_quality(
    report: &DoctorReport,
    redactor: Option<&SecretRedactor>,
) -> serde_json::Value {
    let anns = doctor_report_to_annotations(report);
    format_gitlab_code_quality_json(&anns, redactor)
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn discover_first_existing(root: &Path, candidates: &[&str]) -> Option<PathBuf> {
    for rel in candidates {
        let p = root.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn discover_existing_dir(root: &Path, candidates: &[&str]) -> Option<PathBuf> {
    for rel in candidates {
        let p = root.join(rel);
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

fn discover_first_pbxproj(root: &Path) -> Option<PathBuf> {
    let direct_candidates = [
        "ios/App.xcodeproj/project.pbxproj",
        "App.xcodeproj/project.pbxproj",
    ];
    if let Some(p) = discover_first_existing(root, &direct_candidates) {
        return Some(p);
    }
    for dir_rel in ["", "ios"] {
        let dir = if dir_rel.is_empty() {
            root.to_path_buf()
        } else {
            root.join(dir_rel)
        };
        if let Ok(entries) = fs::read_dir(&dir) {
            let mut found: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        && p.extension().and_then(|e| e.to_str()) == Some("xcodeproj")
                        && p.join("project.pbxproj").is_file()
                })
                .map(|p| p.join("project.pbxproj"))
                .collect();
            found.sort();
            if let Some(first) = found.into_iter().next() {
                return Some(first);
            }
        }
    }
    None
}

fn check_fastlane_configs(
    root: &Path,
    explicit_fastfile: Option<&Path>,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let ff_path = explicit_fastfile
        .map(PathBuf::from)
        .or_else(|| discover_first_existing(root, &["fastlane/Fastfile", "Fastfile"]));

    let Some(ff_path) = ff_path else {
        checks.push(DoctorCheckResult {
            name: "fastlane_configs".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no Fastfile found".to_string(),
        });
        return;
    };

    let rel_ff = rel_display(root, &ff_path);
    let mut errors = 0usize;
    let mut warnings = 0usize;
    let mut parsed_files = Vec::new();

    let config_dir = ff_path.parent().unwrap_or(root);
    let ff_name = ff_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("Fastfile");
    match load_fastfile_with_imports(config_dir, ff_name) {
        Ok(ff) => {
            let total_lanes =
                ff.lanes.len() + ff.platforms.values().map(|p| p.lanes.len()).sum::<usize>();
            parsed_files.push(format!("Fastfile({total_lanes} lanes)"));
            if total_lanes == 0 {
                warnings += 1;
                diagnostics.push(DoctorDiagnostic {
                    check: "fastlane_configs".to_string(),
                    severity: DoctorSeverity::Warning,
                    code: "FASTFILE_NO_LANES".to_string(),
                    file: Some(rel_ff.clone()),
                    line: Some(1),
                    message: "Fastfile defines no lanes".to_string(),
                });
            }
        }
        Err(err) => {
            errors += 1;
            diagnostics.push(DoctorDiagnostic {
                check: "fastlane_configs".to_string(),
                severity: DoctorSeverity::Error,
                code: "FASTFILE_SYNTAX_ERROR".to_string(),
                file: Some(rel_ff.clone()),
                line: Some(1),
                message: format!("Fastfile parse error: {err}"),
            });
        }
    }

    type ConfigFileValidator = fn(&str) -> Result<(), String>;
    let tool_files: &[(&str, ConfigFileValidator)] = &[
        ("Appfile", |s| {
            parse_appfile(s).map(|_| ()).map_err(|e| e.to_string())
        }),
        ("Matchfile", |s| {
            parse_matchfile(s).map(|_| ()).map_err(|e| e.to_string())
        }),
        ("Gymfile", |s| {
            parse_gymfile(s).map(|_| ()).map_err(|e| e.to_string())
        }),
        ("Scanfile", |s| {
            parse_scanfile(s).map(|_| ()).map_err(|e| e.to_string())
        }),
        ("Deliverfile", |s| {
            parse_deliverfile(s).map(|_| ()).map_err(|e| e.to_string())
        }),
        ("Supplyfile", |s| {
            parse_supplyfile(s).map(|_| ()).map_err(|e| e.to_string())
        }),
        ("Snapfile", |s| {
            parse_snapfile(s).map(|_| ()).map_err(|e| e.to_string())
        }),
        ("Pluginfile", |s| {
            parse_pluginfile(s).map(|_| ()).map_err(|e| e.to_string())
        }),
    ];

    for &(fname, parse_fn) in tool_files {
        let p = config_dir.join(fname);
        if p.is_file() {
            let rel_p = rel_display(root, &p);
            match fs::read_to_string(&p) {
                Ok(src) => match parse_fn(&src) {
                    Ok(()) => parsed_files.push(fname.to_string()),
                    Err(err) => {
                        errors += 1;
                        diagnostics.push(DoctorDiagnostic {
                            check: "fastlane_configs".to_string(),
                            severity: DoctorSeverity::Error,
                            code: format!("{}_SYNTAX_ERROR", fname.to_ascii_uppercase()),
                            file: Some(rel_p),
                            line: Some(1),
                            message: format!("{fname} parse error: {err}"),
                        });
                    }
                },
                Err(err) => {
                    errors += 1;
                    diagnostics.push(DoctorDiagnostic {
                        check: "fastlane_configs".to_string(),
                        severity: DoctorSeverity::Error,
                        code: "CONFIG_READ_ERROR".to_string(),
                        file: Some(rel_p),
                        line: None,
                        message: format!("failed reading {fname}: {err}"),
                    });
                }
            }
        }
    }

    let status = status_from_counts(errors, warnings);
    checks.push(DoctorCheckResult {
        name: "fastlane_configs".to_string(),
        status,
        target: Some(rel_ff),
        errors,
        warnings,
        summary: format!("parsed: {}", parsed_files.join(", ")),
    });
}

fn check_pbxproj(
    root: &Path,
    path: Option<&Path>,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(raw_path) = path else {
        checks.push(DoctorCheckResult {
            name: "pbxproj".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no project.pbxproj found".to_string(),
        });
        return;
    };

    let pbx_file = if raw_path.is_dir() {
        raw_path.join("project.pbxproj")
    } else {
        raw_path.to_path_buf()
    };
    let rel = rel_display(root, &pbx_file);

    let src = match fs::read_to_string(&pbx_file) {
        Ok(s) => s,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "pbxproj".to_string(),
                severity: DoctorSeverity::Error,
                code: "PBXPROJ_READ_ERROR".to_string(),
                file: Some(rel.clone()),
                line: None,
                message: format!("failed reading project.pbxproj: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "pbxproj".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "unreadable project.pbxproj".to_string(),
            });
            return;
        }
    };

    let mut errors = 0usize;
    let mut warnings = 0usize;
    match inspect_pbxproj(&src) {
        Ok(summary) => {
            if summary.targets.is_empty() {
                warnings += 1;
                diagnostics.push(DoctorDiagnostic {
                    check: "pbxproj".to_string(),
                    severity: DoctorSeverity::Warning,
                    code: "PBXPROJ_NO_TARGETS".to_string(),
                    file: Some(rel.clone()),
                    line: Some(1),
                    message: "project.pbxproj defines no PBXNativeTarget entries".to_string(),
                });
            }
            for t in &summary.targets {
                for cfg in &t.configurations {
                    if cfg
                        .product_bundle_identifier
                        .as_deref()
                        .unwrap_or("")
                        .is_empty()
                    {
                        errors += 1;
                        diagnostics.push(DoctorDiagnostic {
                            check: "pbxproj".to_string(),
                            severity: DoctorSeverity::Error,
                            code: "PBXPROJ_MISSING_BUNDLE_ID".to_string(),
                            file: Some(rel.clone()),
                            line: None,
                            message: format!(
                                "target '{}' ({}) is missing PRODUCT_BUNDLE_IDENTIFIER",
                                t.name, cfg.name
                            ),
                        });
                    }
                    if cfg.marketing_version.as_deref().unwrap_or("").is_empty() {
                        warnings += 1;
                        diagnostics.push(DoctorDiagnostic {
                            check: "pbxproj".to_string(),
                            severity: DoctorSeverity::Warning,
                            code: "PBXPROJ_MISSING_MARKETING_VERSION".to_string(),
                            file: Some(rel.clone()),
                            line: None,
                            message: format!(
                                "target '{}' ({}) is missing MARKETING_VERSION",
                                t.name, cfg.name
                            ),
                        });
                    }
                    if cfg
                        .current_project_version
                        .as_deref()
                        .unwrap_or("")
                        .is_empty()
                    {
                        warnings += 1;
                        diagnostics.push(DoctorDiagnostic {
                            check: "pbxproj".to_string(),
                            severity: DoctorSeverity::Warning,
                            code: "PBXPROJ_MISSING_BUILD_NUMBER".to_string(),
                            file: Some(rel.clone()),
                            line: None,
                            message: format!(
                                "target '{}' ({}) is missing CURRENT_PROJECT_VERSION",
                                t.name, cfg.name
                            ),
                        });
                    }
                }
            }
            checks.push(DoctorCheckResult {
                name: "pbxproj".to_string(),
                status: status_from_counts(errors, warnings),
                target: Some(rel),
                errors,
                warnings,
                summary: format!("{} native target(s) inspected", summary.targets.len()),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "pbxproj".to_string(),
                severity: DoctorSeverity::Error,
                code: "PBXPROJ_PARSE_ERROR".to_string(),
                file: Some(rel.clone()),
                line: Some(1),
                message: format!("failed parsing project.pbxproj: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "pbxproj".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "invalid project.pbxproj syntax".to_string(),
            });
        }
    }
}

fn check_info_plist(
    root: &Path,
    path: Option<&Path>,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(path) = path else {
        checks.push(DoctorCheckResult {
            name: "info_plist".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no Info.plist found".to_string(),
        });
        return;
    };
    let rel = rel_display(root, path);
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "info_plist".to_string(),
                severity: DoctorSeverity::Error,
                code: "INFO_PLIST_READ_ERROR".to_string(),
                file: Some(rel.clone()),
                line: None,
                message: format!("failed reading Info.plist: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "info_plist".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "unreadable Info.plist".to_string(),
            });
            return;
        }
    };

    let mut errors = 0usize;
    let mut warnings = 0usize;
    match parse_plist_bytes(&bytes) {
        Ok((fmt, val)) => {
            if let Some(dict) = val.as_dict() {
                for &(key, code) in &[
                    ("CFBundleIdentifier", "INFO_PLIST_MISSING_BUNDLE_ID"),
                    (
                        "CFBundleShortVersionString",
                        "INFO_PLIST_MISSING_SHORT_VERSION",
                    ),
                    ("CFBundleVersion", "INFO_PLIST_MISSING_BUILD_VERSION"),
                ] {
                    let present = dict
                        .get(key)
                        .and_then(PlistValue::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    if !present {
                        errors += 1;
                        diagnostics.push(DoctorDiagnostic {
                            check: "info_plist".to_string(),
                            severity: DoctorSeverity::Error,
                            code: code.to_string(),
                            file: Some(rel.clone()),
                            line: Some(1),
                            message: format!("Info.plist is missing required string key '{key}'"),
                        });
                    }
                }
                if !dict.contains_key("MinimumOSVersion")
                    && !dict.contains_key("LSMinimumSystemVersion")
                {
                    warnings += 1;
                    diagnostics.push(DoctorDiagnostic {
                        check: "info_plist".to_string(),
                        severity: DoctorSeverity::Warning,
                        code: "INFO_PLIST_MISSING_MIN_OS".to_string(),
                        file: Some(rel.clone()),
                        line: Some(1),
                        message: "Info.plist does not declare MinimumOSVersion".to_string(),
                    });
                }
                checks.push(DoctorCheckResult {
                    name: "info_plist".to_string(),
                    status: status_from_counts(errors, warnings),
                    target: Some(rel),
                    errors,
                    warnings,
                    summary: format!("valid {fmt:?} Info.plist ({} keys)", dict.len()),
                });
            } else {
                diagnostics.push(DoctorDiagnostic {
                    check: "info_plist".to_string(),
                    severity: DoctorSeverity::Error,
                    code: "INFO_PLIST_NOT_DICT".to_string(),
                    file: Some(rel.clone()),
                    line: Some(1),
                    message: "Info.plist root must be a dictionary".to_string(),
                });
                checks.push(DoctorCheckResult {
                    name: "info_plist".to_string(),
                    status: DoctorCheckStatus::Failed,
                    target: Some(rel),
                    errors: 1,
                    warnings: 0,
                    summary: "Info.plist root is not a dictionary".to_string(),
                });
            }
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "info_plist".to_string(),
                severity: DoctorSeverity::Error,
                code: "INFO_PLIST_PARSE_ERROR".to_string(),
                file: Some(rel.clone()),
                line: Some(1),
                message: format!("failed parsing Info.plist: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "info_plist".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "malformed Info.plist".to_string(),
            });
        }
    }
}

fn check_privacy_manifest(
    root: &Path,
    path: Option<&Path>,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(path) = path else {
        checks.push(DoctorCheckResult {
            name: "privacy_manifest".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no PrivacyInfo.xcprivacy found".to_string(),
        });
        return;
    };
    let rel = rel_display(root, path);
    match validate_privacy_manifest_file(path) {
        Ok(report) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for iss in report.issues {
                let sev = match iss.severity {
                    PrivacyIssueSeverity::Error => {
                        errors += 1;
                        DoctorSeverity::Error
                    }
                    PrivacyIssueSeverity::Warning => {
                        warnings += 1;
                        DoctorSeverity::Warning
                    }
                };
                diagnostics.push(DoctorDiagnostic {
                    check: "privacy_manifest".to_string(),
                    severity: sev,
                    code: iss.code,
                    file: Some(rel.clone()),
                    line: Some(1),
                    message: iss.message,
                });
            }
            checks.push(DoctorCheckResult {
                name: "privacy_manifest".to_string(),
                status: status_from_counts(errors, warnings),
                target: Some(rel),
                errors,
                warnings,
                summary: format!(
                    "{} Required Reason API category(s), {} collected data type(s)",
                    report.manifest.accessed_api_types.len(),
                    report.manifest.collected_data_types.len()
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "privacy_manifest".to_string(),
                severity: DoctorSeverity::Error,
                code: "PRIVACY_MANIFEST_PARSE_ERROR".to_string(),
                file: Some(rel.clone()),
                line: Some(1),
                message: format!("failed parsing PrivacyInfo.xcprivacy: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "privacy_manifest".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "malformed PrivacyInfo.xcprivacy".to_string(),
            });
        }
    }
}

fn check_export_options(
    root: &Path,
    path: Option<&Path>,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(path) = path else {
        checks.push(DoctorCheckResult {
            name: "export_options".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no ExportOptions.plist found".to_string(),
        });
        return;
    };
    let rel = rel_display(root, path);
    match parse_export_options_plist_file(path) {
        Ok(report) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for iss in report.issues {
                let sev = match iss.severity {
                    ExportOptionsSeverity::Error => {
                        errors += 1;
                        DoctorSeverity::Error
                    }
                    ExportOptionsSeverity::Warning => {
                        warnings += 1;
                        DoctorSeverity::Warning
                    }
                };
                diagnostics.push(DoctorDiagnostic {
                    check: "export_options".to_string(),
                    severity: sev,
                    code: iss.code,
                    file: Some(rel.clone()),
                    line: Some(1),
                    message: iss.message,
                });
            }
            checks.push(DoctorCheckResult {
                name: "export_options".to_string(),
                status: status_from_counts(errors, warnings),
                target: Some(rel),
                errors,
                warnings,
                summary: format!(
                    "method={}",
                    report.options.method.as_deref().unwrap_or("<missing>")
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "export_options".to_string(),
                severity: DoctorSeverity::Error,
                code: "EXPORT_OPTIONS_PARSE_ERROR".to_string(),
                file: Some(rel.clone()),
                line: Some(1),
                message: format!("failed parsing ExportOptions.plist: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "export_options".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "malformed ExportOptions.plist".to_string(),
            });
        }
    }
}

fn check_gradle(
    root: &Path,
    path: Option<&Path>,
    min_target_sdk: u32,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(path) = path else {
        checks.push(DoctorCheckResult {
            name: "gradle".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no build.gradle / build.gradle.kts found".to_string(),
        });
        return;
    };
    let rel = rel_display(root, path);
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "gradle".to_string(),
                severity: DoctorSeverity::Error,
                code: "GRADLE_READ_ERROR".to_string(),
                file: Some(rel.clone()),
                line: None,
                message: format!("failed reading gradle file: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "gradle".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "unreadable gradle file".to_string(),
            });
            return;
        }
    };

    let mut errors = 0usize;
    let mut warnings = 0usize;
    match parse_gradle_config(&src) {
        Ok(cfg) => {
            if cfg.application_id.is_none() {
                errors += 1;
                diagnostics.push(DoctorDiagnostic {
                    check: "gradle".to_string(),
                    severity: DoctorSeverity::Error,
                    code: "GRADLE_MISSING_APPLICATION_ID".to_string(),
                    file: Some(rel.clone()),
                    line: Some(1),
                    message: "Android Gradle config is missing applicationId".to_string(),
                });
            }
            if cfg.version_code.is_none() {
                errors += 1;
                diagnostics.push(DoctorDiagnostic {
                    check: "gradle".to_string(),
                    severity: DoctorSeverity::Error,
                    code: "GRADLE_MISSING_VERSION_CODE".to_string(),
                    file: Some(rel.clone()),
                    line: Some(1),
                    message: "Android Gradle config is missing versionCode".to_string(),
                });
            }
            if let Some(target_sdk) = cfg.target_sdk {
                if target_sdk < min_target_sdk {
                    errors += 1;
                    diagnostics.push(DoctorDiagnostic {
                        check: "gradle".to_string(),
                        severity: DoctorSeverity::Error,
                        code: "GRADLE_LOW_TARGET_SDK".to_string(),
                        file: Some(rel.clone()),
                        line: Some(1),
                        message: format!(
                            "targetSdk {target_sdk} is below Google Play minimum policy ({min_target_sdk})"
                        ),
                    });
                }
            } else {
                warnings += 1;
                diagnostics.push(DoctorDiagnostic {
                    check: "gradle".to_string(),
                    severity: DoctorSeverity::Warning,
                    code: "GRADLE_MISSING_TARGET_SDK".to_string(),
                    file: Some(rel.clone()),
                    line: Some(1),
                    message: "Android Gradle config does not specify targetSdk".to_string(),
                });
            }
            if let (Some(min_sdk), Some(target_sdk)) = (cfg.min_sdk, cfg.target_sdk) {
                if min_sdk > target_sdk {
                    errors += 1;
                    diagnostics.push(DoctorDiagnostic {
                        check: "gradle".to_string(),
                        severity: DoctorSeverity::Error,
                        code: "GRADLE_MIN_GT_TARGET_SDK".to_string(),
                        file: Some(rel.clone()),
                        line: Some(1),
                        message: format!(
                            "minSdk ({min_sdk}) cannot be greater than targetSdk ({target_sdk})"
                        ),
                    });
                }
            }
            for (sc_name, sc) in &cfg.signing_configs {
                if sc_name != "debug" && sc.store_password_is_literal {
                    errors += 1;
                    diagnostics.push(DoctorDiagnostic {
                        check: "gradle".to_string(),
                        severity: DoctorSeverity::Error,
                        code: "GRADLE_HARDCODED_SIGNING_PASSWORD".to_string(),
                        file: Some(rel.clone()),
                        line: Some(1),
                        message: format!(
                            "signingConfigs.{sc_name}.storePassword is a hardcoded string literal; read from environment or gradle property instead"
                        ),
                    });
                }
                if sc_name != "debug" && sc.key_password_is_literal {
                    errors += 1;
                    diagnostics.push(DoctorDiagnostic {
                        check: "gradle".to_string(),
                        severity: DoctorSeverity::Error,
                        code: "GRADLE_HARDCODED_KEY_PASSWORD".to_string(),
                        file: Some(rel.clone()),
                        line: Some(1),
                        message: format!(
                            "signingConfigs.{sc_name}.keyPassword is a hardcoded string literal; read from environment or gradle property instead"
                        ),
                    });
                }
            }

            checks.push(DoctorCheckResult {
                name: "gradle".to_string(),
                status: status_from_counts(errors, warnings),
                target: Some(rel),
                errors,
                warnings,
                summary: format!(
                    "appId={} versionCode={:?} targetSdk={:?} signingConfigs={}",
                    cfg.application_id.as_deref().unwrap_or("<none>"),
                    cfg.version_code,
                    cfg.target_sdk,
                    cfg.signing_configs.len()
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "gradle".to_string(),
                severity: DoctorSeverity::Error,
                code: "GRADLE_PARSE_ERROR".to_string(),
                file: Some(rel.clone()),
                line: Some(1),
                message: format!("failed parsing gradle config: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "gradle".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "malformed gradle config".to_string(),
            });
        }
    }
}

fn check_signing_identity(
    root: &Path,
    opts: &DoctorOptions,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let (Some(ref cert_path), Some(ref prof_path)) = (opts.cert.as_ref(), opts.profile.as_ref())
    else {
        checks.push(DoctorCheckResult {
            name: "ios_signing".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no X.509 cert + .mobileprovision pair supplied".to_string(),
        });
        return;
    };

    let rel_cert = rel_display(root, cert_path);
    let rel_prof = rel_display(root, prof_path);
    let target_label = format!("{rel_cert} + {rel_prof}");

    let cert_bytes = match fs::read(cert_path) {
        Ok(b) => b,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "ios_signing".to_string(),
                severity: DoctorSeverity::Error,
                code: "SIGNING_CERT_READ_ERROR".to_string(),
                file: Some(rel_cert),
                line: None,
                message: format!("failed reading certificate: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "ios_signing".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(target_label),
                errors: 1,
                warnings: 0,
                summary: "unreadable signing certificate".to_string(),
            });
            return;
        }
    };
    let prof_bytes = match fs::read(prof_path) {
        Ok(b) => b,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "ios_signing".to_string(),
                severity: DoctorSeverity::Error,
                code: "SIGNING_PROFILE_READ_ERROR".to_string(),
                file: Some(rel_prof),
                line: None,
                message: format!("failed reading .mobileprovision: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "ios_signing".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(target_label),
                errors: 1,
                warnings: 0,
                summary: "unreadable provisioning profile".to_string(),
            });
            return;
        }
    };

    let cert = match parse_x509_auto(&cert_bytes) {
        Ok(c) => c,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "ios_signing".to_string(),
                severity: DoctorSeverity::Error,
                code: "SIGNING_CERT_PARSE_ERROR".to_string(),
                file: Some(rel_cert),
                line: None,
                message: format!("failed parsing X.509 certificate: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "ios_signing".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(target_label),
                errors: 1,
                warnings: 0,
                summary: "invalid X.509 certificate".to_string(),
            });
            return;
        }
    };
    let profile = match parse_mobileprovision(&prof_bytes) {
        Ok(p) => p,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "ios_signing".to_string(),
                severity: DoctorSeverity::Error,
                code: "SIGNING_PROFILE_PARSE_ERROR".to_string(),
                file: Some(rel_prof),
                line: None,
                message: format!("failed parsing .mobileprovision: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "ios_signing".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(target_label),
                errors: 1,
                warnings: 0,
                summary: "invalid provisioning profile".to_string(),
            });
            return;
        }
    };

    let verify_opts = SigningVerifyOptions {
        now_unix: opts.now_unix,
        expected_bundle_id: opts.bundle_id.clone(),
        expected_team_id: opts.team_id.clone(),
        expected_aps_environment: None,
        expected_profile_type: None,
    };
    let report = verify_signing_identity(&cert, &profile, &verify_opts);
    let mut errors = 0usize;
    let mut warnings = 0usize;

    for iss in &report.errors {
        errors += 1;
        diagnostics.push(DoctorDiagnostic {
            check: "ios_signing".to_string(),
            severity: DoctorSeverity::Error,
            code: iss.code.to_ascii_uppercase(),
            file: Some(rel_prof.clone()),
            line: None,
            message: iss.message.clone(),
        });
    }
    for iss in &report.warnings {
        warnings += 1;
        diagnostics.push(DoctorDiagnostic {
            check: "ios_signing".to_string(),
            severity: DoctorSeverity::Warning,
            code: iss.code.to_ascii_uppercase(),
            file: Some(rel_prof.clone()),
            line: None,
            message: iss.message.clone(),
        });
    }

    // Warn if certificate expires within 30 days (even if currently valid)
    let remaining_cert = cert.not_after_unix.saturating_sub(opts.now_unix);
    if remaining_cert > 0 && remaining_cert <= EXPIRY_WARNING_WINDOW_SECS {
        warnings += 1;
        diagnostics.push(DoctorDiagnostic {
            check: "ios_signing".to_string(),
            severity: DoctorSeverity::Warning,
            code: "CERT_EXPIRING_SOON".to_string(),
            file: Some(rel_cert),
            line: None,
            message: format!(
                "signing certificate expires in {} day(s) ({})",
                remaining_cert / 86_400,
                cert.not_after
            ),
        });
    }

    checks.push(DoctorCheckResult {
        name: "ios_signing".to_string(),
        status: status_from_counts(errors, warnings),
        target: Some(target_label),
        errors,
        warnings,
        summary: format!(
            "profile='{}' cert_in_profile={} valid={}",
            profile.name, report.matched_cert_in_profile, report.valid
        ),
    });
}

fn check_apk_manifest(
    root: &Path,
    path: Option<&Path>,
    min_target_sdk: u32,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(path) = path else {
        return;
    };
    let rel = rel_display(root, path);
    match verify_apk_manifest_file(path, ZipLimits::default()) {
        Ok(report) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for iss in report.issues {
                let sev = match iss.severity {
                    ApkIntegritySeverity::Error => {
                        errors += 1;
                        DoctorSeverity::Error
                    }
                    ApkIntegritySeverity::Warning => {
                        warnings += 1;
                        DoctorSeverity::Warning
                    }
                };
                diagnostics.push(DoctorDiagnostic {
                    check: "apk_manifest".to_string(),
                    severity: sev,
                    code: iss.code,
                    file: Some(rel.clone()),
                    line: None,
                    message: iss.message,
                });
            }
            if let Ok(raw) = fs::read(path) {
                if let Ok(zip) = SafeZipArchive::open(&raw, ZipLimits::default()) {
                    if zip.contains("base/manifest/AndroidManifest.xml") {
                        if let Ok(aab_rep) = inspect_aab_protobuf_bytes(&raw, ZipLimits::default())
                        {
                            let preflight =
                                validate_aab_release(&aab_rep, i64::from(min_target_sdk));
                            for iss in preflight.errors.into_iter().chain(preflight.warnings) {
                                let sev = match iss.severity {
                                    AabPreflightSeverity::Error => {
                                        errors += 1;
                                        DoctorSeverity::Error
                                    }
                                    AabPreflightSeverity::Warning => {
                                        warnings += 1;
                                        DoctorSeverity::Warning
                                    }
                                };
                                diagnostics.push(DoctorDiagnostic {
                                    check: "apk_manifest".to_string(),
                                    severity: sev,
                                    code: iss.code,
                                    file: Some(rel.clone()),
                                    line: None,
                                    message: iss.message,
                                });
                            }
                        }
                    } else if let Ok(manifest_bytes) = zip.read_entry("AndroidManifest.xml") {
                        if let Ok(axml) = parse_axml_manifest(&manifest_bytes) {
                            if axml.debuggable == Some(true) {
                                errors += 1;
                                diagnostics.push(DoctorDiagnostic {
                                    check: "apk_manifest".to_string(),
                                    severity: DoctorSeverity::Error,
                                    code: "android_manifest_debuggable_true".to_string(),
                                    file: Some(rel.clone()),
                                    line: None,
                                    message: "Release blocker: compiled AndroidManifest.xml sets android:debuggable=\"true\" — Google Play rejects debuggable APKs".to_string(),
                                });
                            }
                        }
                    }
                }
            }
            checks.push(DoctorCheckResult {
                name: "apk_manifest".to_string(),
                status: status_from_counts(errors, warnings),
                target: Some(rel),
                errors,
                warnings,
                summary: format!(
                    "verified={} tampered={} unsigned={} missing={}",
                    report.verified_entries,
                    report.tampered_entries.len(),
                    report.unsigned_entries.len(),
                    report.missing_entries.len()
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "apk_manifest".to_string(),
                severity: DoctorSeverity::Error,
                code: "APK_ARCHIVE_ERROR".to_string(),
                file: Some(rel.clone()),
                line: None,
                message: format!("failed verifying APK/AAB archive: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "apk_manifest".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "unreadable APK/AAB archive".to_string(),
            });
        }
    }
}

fn check_dsym_match(
    root: &Path,
    ipa_path: &Path,
    dsym_path: &Path,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let rel = rel_display(root, dsym_path);
    match verify_ipa_dsym_match_files(ipa_path, dsym_path, ZipLimits::default()) {
        Ok(report) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for iss in report.errors.into_iter().chain(report.warnings) {
                let sev = match iss.severity {
                    DsymVerificationSeverity::Error => {
                        errors += 1;
                        DoctorSeverity::Error
                    }
                    DsymVerificationSeverity::Warning => {
                        warnings += 1;
                        DoctorSeverity::Warning
                    }
                };
                diagnostics.push(DoctorDiagnostic {
                    check: "dsym_verify".to_string(),
                    severity: sev,
                    code: iss.code,
                    file: Some(rel.clone()),
                    line: None,
                    message: iss.message,
                });
            }
            checks.push(DoctorCheckResult {
                name: "dsym_verify".to_string(),
                status: status_from_counts(errors, warnings),
                target: Some(rel),
                errors,
                warnings,
                summary: format!(
                    "binaries={} slices={}/{} ready={}",
                    report.total_binaries_checked,
                    report.matched_slices,
                    report.total_slices_checked,
                    report.ready_for_symbol_upload
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "dsym_verify".to_string(),
                severity: DoctorSeverity::Error,
                code: "DSYM_VERIFY_ERROR".to_string(),
                file: Some(rel.clone()),
                line: None,
                message: format!("failed verifying .dSYM.zip against .ipa: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "dsym_verify".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "unreadable .dSYM.zip or .ipa archive".to_string(),
            });
        }
    }
}

fn check_ipa_preflight(
    root: &Path,
    path: &Path,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let rel = rel_display(root, path);
    match validate_ipa_preflight_file(path, ZipLimits::default(), &IpaPreflightOptions::default()) {
        Ok(report) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for iss in report.errors.into_iter().chain(report.warnings) {
                let sev = match iss.severity {
                    IosPreflightSeverity::Error => {
                        errors += 1;
                        DoctorSeverity::Error
                    }
                    IosPreflightSeverity::Warning => {
                        warnings += 1;
                        DoctorSeverity::Warning
                    }
                };
                diagnostics.push(DoctorDiagnostic {
                    check: "ipa_preflight".to_string(),
                    severity: sev,
                    code: iss.itms_code.unwrap_or(iss.code),
                    file: Some(rel.clone()),
                    line: None,
                    message: iss.message,
                });
            }
            checks.push(DoctorCheckResult {
                name: "ipa_preflight".to_string(),
                status: status_from_counts(errors, warnings),
                target: Some(rel),
                errors,
                warnings,
                summary: format!(
                    "bundle={} extensions={} usage_checks={} valid={}",
                    report.bundle_identifier.as_deref().unwrap_or("<unknown>"),
                    report.app_extensions.len(),
                    report.required_usage_descriptions.len(),
                    report.valid
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "ipa_preflight".to_string(),
                severity: DoctorSeverity::Error,
                code: "IPA_PREFLIGHT_ERROR".to_string(),
                file: Some(rel.clone()),
                line: None,
                message: format!("failed inspecting IPA archive: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "ipa_preflight".to_string(),
                status: DoctorCheckStatus::Failed,
                target: Some(rel),
                errors: 1,
                warnings: 0,
                summary: "unreadable IPA archive".to_string(),
            });
        }
    }
}

fn check_ios_deliver(
    root: &Path,
    meta_dir: Option<&Path>,
    shots_dir: Option<&Path>,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(meta_dir) = meta_dir else {
        checks.push(DoctorCheckResult {
            name: "ios_deliver".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no iOS metadata directory found".to_string(),
        });
        return;
    };
    let target = Some(rel_display(root, meta_dir));
    match preflight_ios_dir(meta_dir, shots_dir) {
        Ok((_meta, report)) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for iss in report
                .metadata
                .errors
                .iter()
                .chain(report.screenshot_errors.iter())
            {
                errors += 1;
                let loc = iss.locale.as_deref().unwrap_or("global");
                let f = target
                    .as_deref()
                    .map(|t| format!("{t}/{loc}/{}", iss.field))
                    .unwrap_or_else(|| format!("{loc}/{}", iss.field));
                let code = if iss.field.contains("screenshot")
                    || iss.message.contains("PNG")
                    || iss.message.contains("alpha")
                    || iss.message.contains("dimension")
                {
                    "IOS_SCREENSHOT_INVALID"
                } else {
                    "IOS_METADATA_INVALID"
                };
                diagnostics.push(DoctorDiagnostic {
                    check: "ios_deliver".to_string(),
                    severity: DoctorSeverity::Error,
                    code: code.to_string(),
                    file: Some(f),
                    line: None,
                    message: iss.message.clone(),
                });
            }
            for iss in report
                .metadata
                .warnings
                .iter()
                .chain(report.screenshot_warnings.iter())
            {
                warnings += 1;
                let loc = iss.locale.as_deref().unwrap_or("global");
                let f = target
                    .as_deref()
                    .map(|t| format!("{t}/{loc}/{}", iss.field))
                    .unwrap_or_else(|| format!("{loc}/{}", iss.field));
                diagnostics.push(DoctorDiagnostic {
                    check: "ios_deliver".to_string(),
                    severity: DoctorSeverity::Warning,
                    code: "IOS_DELIVER_WARNING".to_string(),
                    file: Some(f),
                    line: None,
                    message: iss.message.clone(),
                });
            }
            checks.push(DoctorCheckResult {
                name: "ios_deliver".to_string(),
                status: status_from_counts(errors, warnings),
                target,
                errors,
                warnings,
                summary: format!(
                    "{} locale(s), {} screenshot(s)",
                    report.metadata.locale_count,
                    report.screenshots.len()
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "ios_deliver".to_string(),
                severity: DoctorSeverity::Error,
                code: "IOS_DELIVER_ERROR".to_string(),
                file: target.clone(),
                line: None,
                message: format!("iOS deliver preflight failed: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "ios_deliver".to_string(),
                status: DoctorCheckStatus::Failed,
                target,
                errors: 1,
                warnings: 0,
                summary: "iOS deliver preflight error".to_string(),
            });
        }
    }
}

fn check_android_supply(
    root: &Path,
    meta_dir: Option<&Path>,
    shots_dir: Option<&Path>,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(meta_dir) = meta_dir else {
        checks.push(DoctorCheckResult {
            name: "android_supply".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no Android metadata directory found".to_string(),
        });
        return;
    };
    let target = Some(rel_display(root, meta_dir));
    match preflight_android_dir(meta_dir, shots_dir) {
        Ok((_meta, report)) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for iss in report
                .metadata
                .errors
                .iter()
                .chain(report.screenshot_errors.iter())
            {
                errors += 1;
                let loc = iss.locale.as_deref().unwrap_or("global");
                let f = target
                    .as_deref()
                    .map(|t| format!("{t}/{loc}/{}", iss.field))
                    .unwrap_or_else(|| format!("{loc}/{}", iss.field));
                let code = if iss.field.contains("screenshot")
                    || iss.field.contains("graphic")
                    || iss.field.contains("icon")
                {
                    "ANDROID_SCREENSHOT_INVALID"
                } else {
                    "ANDROID_METADATA_INVALID"
                };
                diagnostics.push(DoctorDiagnostic {
                    check: "android_supply".to_string(),
                    severity: DoctorSeverity::Error,
                    code: code.to_string(),
                    file: Some(f),
                    line: None,
                    message: iss.message.clone(),
                });
            }
            for iss in report
                .metadata
                .warnings
                .iter()
                .chain(report.screenshot_warnings.iter())
            {
                warnings += 1;
                let loc = iss.locale.as_deref().unwrap_or("global");
                let f = target
                    .as_deref()
                    .map(|t| format!("{t}/{loc}/{}", iss.field))
                    .unwrap_or_else(|| format!("{loc}/{}", iss.field));
                diagnostics.push(DoctorDiagnostic {
                    check: "android_supply".to_string(),
                    severity: DoctorSeverity::Warning,
                    code: "ANDROID_SUPPLY_WARNING".to_string(),
                    file: Some(f),
                    line: None,
                    message: iss.message.clone(),
                });
            }
            checks.push(DoctorCheckResult {
                name: "android_supply".to_string(),
                status: status_from_counts(errors, warnings),
                target,
                errors,
                warnings,
                summary: format!(
                    "{} locale(s), {} screenshot(s)",
                    report.metadata.locale_count,
                    report.screenshots.len()
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "android_supply".to_string(),
                severity: DoctorSeverity::Error,
                code: "ANDROID_SUPPLY_ERROR".to_string(),
                file: target.clone(),
                line: None,
                message: format!("Android supply preflight failed: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "android_supply".to_string(),
                status: DoctorCheckStatus::Failed,
                target,
                errors: 1,
                warnings: 0,
                summary: "Android supply preflight error".to_string(),
            });
        }
    }
}

fn check_app_icon(
    root: &Path,
    app_icon_dir: Option<&Path>,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let Some(dir) = app_icon_dir else {
        checks.push(DoctorCheckResult {
            name: "app_icon".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no AppIcon.appiconset found".to_string(),
        });
        return;
    };
    let target = Some(rel_display(root, dir));
    match validate_appiconset_dir(dir) {
        Ok(report) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for err in &report.errors {
                errors += 1;
                let file = err
                    .filename
                    .as_deref()
                    .and_then(|f| target.as_deref().map(|t| format!("{t}/{f}")))
                    .or_else(|| target.clone());
                diagnostics.push(DoctorDiagnostic {
                    check: "app_icon".to_string(),
                    severity: DoctorSeverity::Error,
                    code: err.code.to_ascii_uppercase(),
                    file,
                    line: None,
                    message: err.message.clone(),
                });
            }
            for warn in &report.warnings {
                warnings += 1;
                let file = warn
                    .filename
                    .as_deref()
                    .and_then(|f| target.as_deref().map(|t| format!("{t}/{f}")))
                    .or_else(|| target.clone());
                diagnostics.push(DoctorDiagnostic {
                    check: "app_icon".to_string(),
                    severity: DoctorSeverity::Warning,
                    code: warn.code.to_ascii_uppercase(),
                    file,
                    line: None,
                    message: warn.message.clone(),
                });
            }
            checks.push(DoctorCheckResult {
                name: "app_icon".to_string(),
                status: status_from_counts(errors, warnings),
                target,
                errors,
                warnings,
                summary: format!(
                    "{} slot(s) checked, 1024x1024 marketing icon: {}",
                    report.slots_checked,
                    if report.has_marketing_1024 {
                        "ok"
                    } else {
                        "missing"
                    }
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "app_icon".to_string(),
                severity: DoctorSeverity::Error,
                code: "APPICON_PARSE_ERROR".to_string(),
                file: target.clone(),
                line: None,
                message: format!("failed validating AppIcon.appiconset: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "app_icon".to_string(),
                status: DoctorCheckStatus::Failed,
                target,
                errors: 1,
                warnings: 0,
                summary: "AppIcon.appiconset parse error".to_string(),
            });
        }
    }
}

fn check_entitlements(
    root: &Path,
    opts: &DoctorOptions,
    checks: &mut Vec<DoctorCheckResult>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    let ent_path = opts.entitlements.clone().or_else(|| {
        discover_first_existing(
            root,
            &[
                "App.entitlements",
                "ios/App.entitlements",
                "ios/App/App.entitlements",
            ],
        )
    });
    let (Some(ent_path), Some(profile_path)) = (ent_path, opts.profile.as_deref()) else {
        checks.push(DoctorCheckResult {
            name: "entitlements".to_string(),
            status: DoctorCheckStatus::Skipped,
            target: None,
            errors: 0,
            warnings: 0,
            summary: "no .entitlements + .mobileprovision pair supplied".to_string(),
        });
        return;
    };

    let target = Some(rel_display(root, &ent_path));
    let ent_bytes = match fs::read(&ent_path) {
        Ok(b) => b,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "entitlements".to_string(),
                severity: DoctorSeverity::Error,
                code: "ENTITLEMENTS_READ_ERROR".to_string(),
                file: target.clone(),
                line: None,
                message: format!("failed reading entitlements file: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "entitlements".to_string(),
                status: DoctorCheckStatus::Failed,
                target,
                errors: 1,
                warnings: 0,
                summary: "entitlements read error".to_string(),
            });
            return;
        }
    };
    let prof_bytes = match fs::read(profile_path) {
        Ok(b) => b,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "entitlements".to_string(),
                severity: DoctorSeverity::Error,
                code: "PROFILE_READ_ERROR".to_string(),
                file: Some(rel_display(root, profile_path)),
                line: None,
                message: format!("failed reading provisioning profile: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "entitlements".to_string(),
                status: DoctorCheckStatus::Failed,
                target,
                errors: 1,
                warnings: 0,
                summary: "profile read error".to_string(),
            });
            return;
        }
    };

    let profile = match parse_mobileprovision(&prof_bytes) {
        Ok(p) => p,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "entitlements".to_string(),
                severity: DoctorSeverity::Error,
                code: "PROFILE_PARSE_ERROR".to_string(),
                file: Some(rel_display(root, profile_path)),
                line: None,
                message: format!("failed parsing provisioning profile: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "entitlements".to_string(),
                status: DoctorCheckStatus::Failed,
                target,
                errors: 1,
                warnings: 0,
                summary: "profile parse error".to_string(),
            });
            return;
        }
    };

    let verify_opts = EntitlementsVerifyOptions {
        expected_bundle_id: opts.bundle_id.clone(),
    };
    match validate_entitlements_against_profile(&ent_bytes, &profile, &verify_opts) {
        Ok(report) => {
            let mut errors = 0usize;
            let mut warnings = 0usize;
            for err in &report.errors {
                errors += 1;
                let code = err
                    .itms_code
                    .as_deref()
                    .map(|c| c.replace('-', "_"))
                    .unwrap_or_else(|| err.code.to_ascii_uppercase());
                diagnostics.push(DoctorDiagnostic {
                    check: "entitlements".to_string(),
                    severity: DoctorSeverity::Error,
                    code,
                    file: target.clone(),
                    line: None,
                    message: err.message.clone(),
                });
            }
            for warn in &report.warnings {
                warnings += 1;
                diagnostics.push(DoctorDiagnostic {
                    check: "entitlements".to_string(),
                    severity: DoctorSeverity::Warning,
                    code: warn.code.to_ascii_uppercase(),
                    file: target.clone(),
                    line: None,
                    message: warn.message.clone(),
                });
            }
            checks.push(DoctorCheckResult {
                name: "entitlements".to_string(),
                status: status_from_counts(errors, warnings),
                target,
                errors,
                warnings,
                summary: format!(
                    "{} entitlement key(s) checked against profile '{}'",
                    report.checked_keys.len(),
                    report.profile_name
                ),
            });
        }
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                check: "entitlements".to_string(),
                severity: DoctorSeverity::Error,
                code: "ENTITLEMENTS_PARSE_ERROR".to_string(),
                file: target.clone(),
                line: None,
                message: format!("failed parsing .entitlements plist: {err}"),
            });
            checks.push(DoctorCheckResult {
                name: "entitlements".to_string(),
                status: DoctorCheckStatus::Failed,
                target,
                errors: 1,
                warnings: 0,
                summary: "entitlements parse error".to_string(),
            });
        }
    }
}

fn status_from_counts(errors: usize, warnings: usize) -> DoctorCheckStatus {
    if errors > 0 {
        DoctorCheckStatus::Failed
    } else if warnings > 0 {
        DoctorCheckStatus::Warning
    } else {
        DoctorCheckStatus::Passed
    }
}

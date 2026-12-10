#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use fastlane_rs_core::{
    aggregate_cobertura_reports, aggregate_junit_reports, analyze_fastfile_call_graph,
    analyze_fastfile_migration, asc_cancel_review_submission,
    asc_create_and_attach_encryption_declaration, asc_create_phased_release,
    asc_delete_phased_release, asc_patch_age_rating_declaration, asc_submit_and_poll_review,
    asc_update_phased_release, audit_dependencies, audit_l10n_catalog, base64_decode,
    base64_encode, build_cms_signed_mobileprovision, build_github_release_payload,
    build_gitlab_release_payload, build_jar_manifest_and_sf, build_jpeg_bytes, build_macho_64,
    build_macho_fat, build_macho_fat_from_slices, build_macho_thin, build_minimal_jpeg,
    build_minimal_png, build_png_bytes, build_sarif_2_1_0, build_x509_cert_der, bump_gradle,
    bump_plist, calculate_next_semver, compile_gradle_command, compile_gym_command,
    compile_scan_command, crc32_ieee, decode_jwt, decode_zigzag32, decode_zigzag64,
    decrypt_match_file_auto, decrypt_openssl_base64, decrypt_openssl_raw,
    deeplinks_report_to_sarif, detect_ci_provider, diff_builds_bytes, encode_aapt_feature_manifest,
    encode_aapt_manifest, encode_android_axml_manifest, encode_android_proto_manifest,
    encode_axml_manifest, encode_bplist, encode_bundle_config_detailed, encode_bundle_config_pb,
    encode_zigzag32, encode_zigzag64, encrypt_openssl_base64_with_salt,
    encrypt_openssl_raw_with_salt, es256_generate_keypair_pem, es256_public_key_pem_from_private,
    evaluate_coverage_gate, evaluate_train_step, execute_android_governed_release,
    execute_deliver_incremental_sync, execute_fastfile, execute_ios_governed_release,
    execute_supply_incremental_sync, export_xliff_1_2, format_audit_annotations,
    format_call_graph_dot, format_changelog_from_commits, format_ci_annotations,
    format_coverage_annotations, format_coverage_gitlab_code_quality, format_coverage_markdown,
    format_doctor_annotations, format_doctor_gitlab_code_quality, format_gitlab_code_quality_json,
    format_migration_report, generate_ci_workflow_from_fastfile, generate_cyclonedx_1_5_sbom,
    generate_export_options_plist, generate_grouped_changelog, hex_decode, hex_encode,
    increment_pbxproj_build_number, increment_pbxproj_version_number, inspect_aab_protobuf_bytes,
    inspect_android_archive_bytes, inspect_apk_axml_bytes, inspect_apk_detailed_bytes,
    inspect_archive_privacy_manifests, inspect_ipa_bytes, inspect_ipa_detailed_bytes,
    inspect_pbxproj, inspect_xcarchive_map, inspect_xcarchive_zip_bytes, is_ci_env,
    l10n_report_to_sarif, list_lanes, load_fastlane_dotenv_from_map, load_l10n_from_map,
    manual_rollback_train, merge_coverage_reports, parse_aapt_manifest, parse_aasa_bytes,
    parse_android_manifest_deeplinks_xml, parse_android_metadata_map, parse_android_strings_xml,
    parse_appfile, parse_assetlinks_bytes, parse_axml_manifest, parse_build_log,
    parse_bundle_config_detailed, parse_cobertura_xml, parse_coverage_auto,
    parse_coverage_with_format, parse_deeplink_url, parse_deliverfile, parse_dotenv,
    parse_entitlements_bytes, parse_export_options_plist_bytes, parse_fastfile,
    parse_fastfile_with_imports, parse_gradle_config, parse_gradle_libs_versions_toml,
    parse_gradle_lockfile, parse_gradle_version, parse_gymfile, parse_ios_metadata_map,
    parse_ios_strings_bytes, parse_ios_stringsdict_bytes, parse_iso8601_utc_to_unix,
    parse_junit_xml, parse_macho_bytes, parse_macho_uuid_str, parse_matchfile,
    parse_mobileprovision, parse_mobileprovision_cms, parse_package_resolved, parse_pluginfile,
    parse_podfile_lock, parse_proguard_mapping, parse_scanfile, parse_snapfile, parse_supplyfile,
    parse_testers_csv, parse_x509_der, parse_x509_pem, parse_xcstrings, parse_xliff_1_2,
    parse_xml_plist_value, plan_deliver_diff, plan_supply_diff, play_upload_internal_app_sharing,
    preflight_android_supply, preflight_ios_deliver, publish_github_release,
    publish_gitlab_release, render_deliver_html_preview, resume_halted_train, retrace_stack_trace,
    rs256_public_key_pem_from_private, run_doctor, run_unified_audit_in_memory,
    scaffold_fastlane_project, sha1, sha256, start_stateful_asc_mock,
    start_stateful_asc_mock_with_config, start_stateful_asc_release_mock,
    start_stateful_deliver_sync_mock, start_stateful_github_release_mock,
    start_stateful_gitlab_release_mock, start_stateful_gplay_governance_mock,
    start_stateful_gplay_mock, start_stateful_gplay_mock_with_config,
    start_stateful_supply_sync_mock, sync_testflight_testers_csv, update_gradle_config,
    update_pbxproj_app_identifier, update_pbxproj_code_signing,
    validate_aab_feature_delivery_bytes, validate_aab_release, validate_age_rating_declaration,
    validate_android_metadata, validate_appiconset_map, validate_axml_manifest_release,
    validate_cyclonedx_1_5_sbom, validate_entitlements_against_profile,
    validate_generated_workflow, validate_ios_metadata, validate_ipa_preflight_bytes,
    validate_play_inapp_products, validate_privacy_manifest_bytes, validate_sarif_2_1_0,
    validate_screenshots_map, validate_signing_matrix, validate_storekit_str,
    validate_xcarchive_map_signing, validate_xliff_1_2, verify_apk_manifest_bytes,
    verify_audit_trail, verify_deeplinks_in_memory, verify_es256_jwt, verify_ipa_dsym_match_bytes,
    verify_rs256_jwt, verify_signing_identity, wrap_plist_in_cms_envelope, x509_der_to_pem,
    AabBudgetOptions, AabFeatureModuleSpec, AabManifestComponent, AabManifestSpec,
    AgeRatingDeclarationSpec, AndroidGovernedReleaseParams, AndroidSigningMode, AnnotationSeverity,
    AppEncryptionDeclarationSpec, AppStoreConnectClient, AppStoreConnectJwtConfig, AscMockConfig,
    AscMockSeedBuild, AscReleaseMockConfig, AscReviewSubmissionParams, AuditSigningKey,
    AuditVerificationKey, AxmlManifestSpec, AxmlStringPoolEncoding, BuildDiffAuditInput,
    BuildDiffOptions, BuildNumberUpdate, BuildTool, BundleConfigDetails, BundleSplitDimension,
    BundleType, ChangelogOptions, ChunkedTestFlightUploadParams, CiAnnotation, CiGenOptions,
    CiGenProvider, CiProvider, CodeSigningUpdate, CoverageFormat, CoverageGateOptions,
    CycloneDxSbomOptions, DeepLinkVerifyInput, DeliverIncrementalSyncParams,
    DependencyAuditOptions, DistributionChannel, DoctorOptions, DsymMatchStatus,
    EntitlementsVerifyOptions, ExecutionConfig, ExportOptions, FastlaneError,
    FullTestFlightReleaseParams, GateOutcome, GitCommit, GitHubReleaseParams, GitLabAssetLink,
    GitLabReleaseParams, GooglePlayClient, GoogleServiceAccountJson, GplayGovernanceMockConfig,
    GplayMockConfig, GradleConfigUpdate, GroupedChangelogOptions, InitPlatform,
    IosGovernedReleaseParams, IosSigningMode, IpaPreflightOptions, L10nAuditOptions, L10nCatalog,
    LocalScreenshotAsset, MachoBuildVersionSpec, MachoFileType, MachoKind, MachoSliceSpec,
    MergeCommitFiltering, MobileDependency, MockRouteResponse, OpenSslKdf, ParsedAndroidManifest,
    PbxFilter, PhasedReleaseState, PlayArtifactKind, PlayBinaryReleaseParams,
    PlayBinaryReleaseWithMappingParams, PlayCountryTargetingSpec, PlayFeatureCondition,
    PlayInAppProduct, PlayInternalSharingUploadParams, PlayModuleDeliveryMode,
    PlayPromoteTrackParams, PlayRolloutAction, PlayRolloutControlParams,
    PlayStagedRolloutUpdateParams, PlayTrackCountryAvailability, PlayTrackRelease, PlistFormat,
    PlistValue, ProtoDecoder, ProtoEncoder, ProtoValue, ProvisioningProfileType,
    RecordingMockServer, ReleaseAsset, ReleaseGateMetrics, ReleaseGatePolicy, ReleaseMockConfig,
    ReleaseTrain, ReleaseTrainPolicy, RemoteLocaleState, RemoteScreenshotAsset, RetryPolicy,
    ReviewSubmissionState, SarifLevel, ScreenshotPlatform, ScreenshotValidationOptions,
    SecretRedactor, SemVerCalculationOptions, SigningMatrixTarget, SigningVerifyOptions,
    SplitDimensionKind, StageTelemetry, StepPhase, StoreDiffOptions, StoreKitValidationOptions,
    StoreSyncMockConfig, SupplyIncrementalSyncParams, TestFlightBulkSyncParams, TestX509Spec,
    TransientFault, UnifiedAuditFinding, UnifiedAuditInput, Value, VersionBumpKind,
    VersionCodeUpdate, VersionUpdate, WireType, XcarchiveOptions, XliffExportOptions, ZipLimits,
    ZipWriter, CPU_TYPE_ARM64, CPU_TYPE_X86_64, DEFAULT_MIN_PLAY_TARGET_SDK,
    DEFAULT_PLAY_MAX_BASE_BYTES, DEFAULT_PLAY_MAX_INSTALL_TIME_BYTES, MACHO_CPU_TYPE_ARM,
    MACHO_CPU_TYPE_ARM64, MACHO_CPU_TYPE_X86, MACHO_CPU_TYPE_X86_64, MH_PIE, MH_TWOLEVEL,
    OID_PKCS7_DATA, OID_PKCS7_SIGNED_DATA, RES_STRING_POOL_TYPE, RES_XML_END_ELEMENT_TYPE,
    RES_XML_START_ELEMENT_TYPE, RES_XML_TYPE, SARIF_2_1_0_SCHEMA, SARIF_2_1_0_VERSION,
    XLIFF_1_2_NAMESPACE,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command as ProcessCommand, Stdio};
use std::time::Instant;

#[derive(Debug, Parser)]
#[command(name = "fastlane_rs-parity")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Verify {
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        live_oracle: bool,
    },
    Bench,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    repo: String,
    upstream: String,
    cases: Vec<ManifestCase>,
}

#[derive(Debug, Deserialize)]
struct ManifestCase {
    id: String,
    category: Option<String>,
    description: String,
    fixture: String,
}

#[derive(Debug, Serialize)]
struct CaseReport {
    id: String,
    category: String,
    description: String,
    passed: bool,
    elapsed_us: u128,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ParityReport {
    repo: String,
    upstream: String,
    passed: usize,
    total: usize,
    pass_rate_pct: f64,
    total_elapsed_us: u128,
    live_oracle: bool,
    cases: Vec<CaseReport>,
}

fn json_to_value(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::String(n.to_string())
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(arr) => Value::Array(arr.iter().map(json_to_value).collect()),
        serde_json::Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, val) in map {
                out.insert(k.clone(), json_to_value(val));
            }
            Value::Map(out)
        }
    }
}

fn phase_label(phase: &StepPhase) -> String {
    match phase {
        StepPhase::BeforeAll => "before_all".to_string(),
        StepPhase::BeforeEach => "before_each".to_string(),
        StepPhase::Lane(name) => format!("lane:{name}"),
        StepPhase::AfterEach => "after_each".to_string(),
        StepPhase::AfterAll => "after_all".to_string(),
        StepPhase::Error => "error".to_string(),
    }
}

fn parse_version_update(raw: &str) -> VersionUpdate {
    match raw {
        "patch" => VersionUpdate::Bump(VersionBumpKind::Patch),
        "minor" => VersionUpdate::Bump(VersionBumpKind::Minor),
        "major" => VersionUpdate::Bump(VersionBumpKind::Major),
        other => VersionUpdate::Set(other.to_string()),
    }
}

fn eval_lane_plan(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ff_src = fixture["fastfile"].as_str().unwrap_or("");
    let parsed = parse_fastfile(ff_src)?;

    // Optional lanes-list verification
    if let Some(expected_lanes) = fixture.get("expected_lanes").and_then(|v| v.as_array()) {
        let actual_lanes = list_lanes(&parsed);
        let actual_json: Vec<serde_json::Value> = actual_lanes
            .iter()
            .map(|l| {
                serde_json::json!({
                    "platform": l.platform,
                    "name": l.name,
                    "description": l.description,
                    "is_private": l.is_private,
                })
            })
            .collect();
        if actual_json != *expected_lanes {
            return Ok((
                false,
                format!("lanes mismatch: got {actual_json:?}, expected {expected_lanes:?}"),
            ));
        }
        if fixture.get("lane").is_none() {
            return Ok((true, format!("lanes={}", actual_lanes.len())));
        }
    }

    let plat = fixture.get("platform").and_then(|v| v.as_str());
    let lane = fixture["lane"].as_str().unwrap_or("beta");

    let mut cfg = ExecutionConfig {
        dry_run: true,
        ..ExecutionConfig::default()
    };

    if let Some(env_obj) = fixture.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                cfg.env.insert(k.clone(), s.to_string());
            }
        }
    }
    if let Some(opts_obj) = fixture.get("options").and_then(|v| v.as_object()) {
        for (k, v) in opts_obj {
            cfg.options.insert(k.clone(), json_to_value(v));
        }
    }
    if let Some(app_src) = fixture.get("appfile").and_then(|v| v.as_str()) {
        cfg.appfile = Some(parse_appfile(app_src)?);
    }
    if let Some(match_src) = fixture.get("matchfile").and_then(|v| v.as_str()) {
        cfg.matchfile = Some(parse_matchfile(match_src)?);
    }
    if let Some(deliver_src) = fixture.get("deliverfile").and_then(|v| v.as_str()) {
        cfg.deliverfile = Some(parse_deliverfile(deliver_src)?);
    }
    if let Some(gym_src) = fixture.get("gymfile").and_then(|v| v.as_str()) {
        cfg.gymfile = Some(parse_gymfile(gym_src)?);
    }

    let exec_res = execute_fastfile(&parsed, plat, lane, &cfg);

    if let Some(expected_err) = fixture.get("expected_error").and_then(|v| v.as_str()) {
        return match exec_res {
            Err(FastlaneError::PrivateLaneDirectInvocation { .. })
                if expected_err == "PrivateLaneDirectInvocation" =>
            {
                Ok((true, "rejected direct private_lane invocation".to_string()))
            }
            Err(FastlaneError::LaneNotFound { .. }) if expected_err == "LaneNotFound" => {
                Ok((true, "rejected missing lane".to_string()))
            }
            Err(other) => Ok((
                false,
                format!("unexpected error {other}, expected {expected_err}"),
            )),
            Ok(_) => Ok((
                false,
                format!("expected error {expected_err}, but lane succeeded"),
            )),
        };
    }

    let trace = exec_res?;
    let actual_steps: Vec<String> = trace.steps.iter().map(|s| s.action.clone()).collect();
    let expected_steps: Vec<String> = fixture["expected_steps"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let mut ok = actual_steps == expected_steps;
    let mut notes = vec![format!("steps={actual_steps:?}")];

    if let Some(exp_plat) = fixture.get("expected_platform").and_then(|v| v.as_str()) {
        if trace.platform != exp_plat {
            ok = false;
            notes.push(format!("platform={} != {exp_plat}", trace.platform));
        }
    }

    if let Some(exp_canon) = fixture
        .get("expected_canonical_steps")
        .and_then(|v| v.as_array())
    {
        let actual_canon: Vec<String> = trace
            .steps
            .iter()
            .map(|s| s.canonical_action.clone())
            .collect();
        let expected_canon: Vec<String> = exp_canon
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if actual_canon != expected_canon {
            ok = false;
            notes.push(format!("canonical={actual_canon:?} != {expected_canon:?}"));
        }
    }

    if let Some(exp_phases) = fixture.get("expected_phases").and_then(|v| v.as_array()) {
        let actual_phases: Vec<String> =
            trace.steps.iter().map(|s| phase_label(&s.phase)).collect();
        let expected_phases: Vec<String> = exp_phases
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if actual_phases != expected_phases {
            ok = false;
            notes.push(format!("phases={actual_phases:?} != {expected_phases:?}"));
        }
    }

    if let Some(exp_ok) = fixture.get("expected_succeeded").and_then(|v| v.as_bool()) {
        if trace.succeeded != exp_ok {
            ok = false;
            notes.push(format!("succeeded={} != {exp_ok}", trace.succeeded));
        }
    }

    if let Some(exp_err_handler) = fixture
        .get("expected_error_handler_ran")
        .and_then(|v| v.as_bool())
    {
        if trace.error_handler_ran != exp_err_handler {
            ok = false;
            notes.push(format!(
                "error_handler_ran={} != {exp_err_handler}",
                trace.error_handler_ran
            ));
        }
    }

    if let Some(kwarg_checks) = fixture
        .get("expected_step_kwargs")
        .and_then(|v| v.as_object())
    {
        for (idx_str, expected_map) in kwarg_checks {
            let idx: usize = idx_str.parse()?;
            let Some(step) = trace.steps.get(idx) else {
                ok = false;
                notes.push(format!("missing step index {idx}"));
                continue;
            };
            if let Some(obj) = expected_map.as_object() {
                for (k, exp_val) in obj {
                    let expected_v = json_to_value(exp_val);
                    if step.kwargs.get(k) != Some(&expected_v) {
                        ok = false;
                        notes.push(format!(
                            "step[{idx}].kwargs[{k}]={:?} != {expected_v:?}",
                            step.kwargs.get(k)
                        ));
                    }
                }
            }
        }
    }

    if let Some(ctx_checks) = fixture
        .get("expected_lane_context")
        .and_then(|v| v.as_object())
    {
        for (k, exp_val) in ctx_checks {
            let expected_v = json_to_value(exp_val);
            if trace.lane_context.get(k) != Some(&expected_v) {
                ok = false;
                notes.push(format!(
                    "lane_context[{k}]={:?} != {expected_v:?}",
                    trace.lane_context.get(k)
                ));
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_plist_bump(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let xml = fixture["plist_xml"].as_str().unwrap_or("");
    let bn = fixture
        .get("build_number")
        .and_then(|v| v.as_str())
        .map(|s| {
            if s == "increment" {
                BuildNumberUpdate::Increment
            } else {
                BuildNumberUpdate::Set(s.to_string())
            }
        });
    let ver = fixture
        .get("version")
        .and_then(|v| v.as_str())
        .map(parse_version_update);

    let res = bump_plist(xml, bn, ver)?;
    let mut ok = true;
    if let Some(exp_bn) = fixture
        .get("expected_build_number")
        .and_then(|v| v.as_str())
    {
        if res.new_build_number.as_deref() != Some(exp_bn) {
            ok = false;
        }
    }
    if let Some(exp_ver) = fixture.get("expected_version").and_then(|v| v.as_str()) {
        if res.new_version.as_deref() != Some(exp_ver) {
            ok = false;
        }
    }
    if let Some(exp_xml) = fixture.get("expected_xml").and_then(|v| v.as_str()) {
        if res.content != exp_xml {
            ok = false;
        }
    }
    Ok((
        ok,
        format!(
            "build={:?}->{:?}, version={:?}->{:?}",
            res.old_build_number, res.new_build_number, res.old_version, res.new_version
        ),
    ))
}

fn eval_gradle_bump(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let src = fixture["gradle_src"].as_str().unwrap_or("");
    let info = parse_gradle_version(src)?;
    let vc = fixture.get("version_code").and_then(|v| {
        if let Some(s) = v.as_str() {
            if s == "increment" {
                Some(VersionCodeUpdate::Increment)
            } else {
                s.parse::<u64>().ok().map(VersionCodeUpdate::Set)
            }
        } else {
            v.as_u64().map(VersionCodeUpdate::Set)
        }
    });
    let vn = fixture
        .get("version_name")
        .and_then(|v| v.as_str())
        .map(parse_version_update);

    let res = bump_gradle(src, vc, vn)?;
    let mut ok = true;
    if let Some(exp_kts) = fixture
        .get("expected_is_kotlin_dsl")
        .and_then(|v| v.as_bool())
    {
        if info.is_kotlin_dsl != exp_kts {
            ok = false;
        }
    }
    if let Some(exp_vc) = fixture
        .get("expected_version_code")
        .and_then(|v| v.as_u64())
    {
        if res.new_version_code != Some(exp_vc) {
            ok = false;
        }
    }
    if let Some(exp_vn) = fixture
        .get("expected_version_name")
        .and_then(|v| v.as_str())
    {
        if res.new_version_name.as_deref() != Some(exp_vn) {
            ok = false;
        }
    }
    if let Some(exp_src) = fixture.get("expected_gradle").and_then(|v| v.as_str()) {
        if res.content != exp_src {
            ok = false;
        }
    }
    Ok((
        ok,
        format!(
            "kts={}, code={:?}->{:?}, name={:?}->{:?}",
            info.is_kotlin_dsl,
            res.old_version_code,
            res.new_version_code,
            res.old_version_name,
            res.new_version_name
        ),
    ))
}

fn eval_jwt_es256(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let scope: Vec<String> = fixture["scope"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let cfg = AppStoreConnectJwtConfig {
        key_id: fixture["key_id"].as_str().unwrap_or("").to_string(),
        issuer_id: fixture["issuer_id"].as_str().unwrap_or("").to_string(),
        issued_at: fixture["issued_at"].as_u64().unwrap_or(0),
        ttl_seconds: fixture["ttl_seconds"].as_u64().unwrap_or(600),
        scope,
    };
    let token = cfg.build_deterministic_token(b"parity-key")?;
    let decoded = decode_jwt(&token)?;

    let mut ok = decoded.header == fixture["expected_header"]
        && decoded.claims == fixture["expected_claims"]
        && decoded.signature_len == 64;

    if let Some(bad_ttl) = fixture.get("reject_ttl_seconds").and_then(|v| v.as_u64()) {
        let bad = AppStoreConnectJwtConfig {
            ttl_seconds: bad_ttl,
            ..cfg
        };
        if bad.build_signing_input().is_ok() {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "alg={}, kid={}, aud={}, sig_len={}",
            decoded.header["alg"].as_str().unwrap_or(""),
            decoded.header["kid"].as_str().unwrap_or(""),
            decoded.claims["aud"].as_str().unwrap_or(""),
            decoded.signature_len
        ),
    ))
}

fn eval_jwt_es256_real(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let p8_pem = fixture["private_key_pem"].as_str().unwrap_or("");
    let pub_pem = es256_public_key_pem_from_private(p8_pem)?;
    let scope: Vec<String> = fixture["scope"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let cfg = AppStoreConnectJwtConfig {
        key_id: fixture["key_id"].as_str().unwrap_or("").to_string(),
        issuer_id: fixture["issuer_id"].as_str().unwrap_or("").to_string(),
        issued_at: fixture["issued_at"].as_u64().unwrap_or(0),
        ttl_seconds: fixture["ttl_seconds"].as_u64().unwrap_or(600),
        scope,
    };
    let token = cfg.sign_es256_pem(p8_pem)?;
    let verified = verify_es256_jwt(&token, &pub_pem)?;

    // Tampered token MUST fail verification
    let tampered = format!("{token}A");
    let tamper_rejected = verify_es256_jwt(&tampered, &pub_pem).is_err();

    let ok = verified.header == fixture["expected_header"]
        && verified.claims == fixture["expected_claims"]
        && verified.signature_len == 64
        && tamper_rejected;

    Ok((
        ok,
        format!(
            "ES256 P-256 verified=true, sig_len={}, tamper_rejected={tamper_rejected}",
            verified.signature_len
        ),
    ))
}

fn eval_jwt_rs256_oauth(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sa_json = serde_json::to_string(&fixture["service_account"])?;
    let sa = GoogleServiceAccountJson::from_json_str(&sa_json)?;
    let issued_at = fixture["issued_at"].as_u64().unwrap_or(1_700_000_000);
    let ttl = fixture["ttl_seconds"].as_u64().unwrap_or(3600);
    let pub_pem = rs256_public_key_pem_from_private(&sa.private_key)?;

    let assertion = sa.sign_oauth_assertion(issued_at, ttl)?;
    let verified = verify_rs256_jwt(&assertion, &pub_pem)?;
    let tamper_rejected = verify_rs256_jwt(&format!("{assertion}X"), &pub_pem).is_err();

    let server = start_stateful_gplay_mock(Some(pub_pem), 100)?;
    let oauth_resp = sa.exchange_oauth_token(&server.base_url(), issued_at, ttl)?;
    let recorded = server.finish();

    let ok = verified.header["alg"] == "RS256"
        && verified.claims["iss"] == sa.client_email
        && verified.signature_len == 256
        && tamper_rejected
        && oauth_resp.token_type == "Bearer"
        && !oauth_resp.access_token.is_empty()
        && recorded.len() == 1
        && recorded[0].path == "/token";

    Ok((
        ok,
        format!(
            "RS256 verified=true, sig_len={}, oauth_token={}, tamper_rejected={tamper_rejected}",
            verified.signature_len, oauth_resp.token_type
        ),
    ))
}

fn run_openssl_cmd(args: &[&str], stdin_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = ProcessCommand::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed spawning openssl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .map_err(|e| format!("failed writing stdin to openssl: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for openssl: {e}"))?;
    if !output.status.success() {
        return Err(format!("openssl exited with {}", output.status));
    }
    Ok(output.stdout)
}

fn eval_match_vault_openssl(
    fixture: &serde_json::Value,
    run_external_openssl: bool,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let plaintext = fixture["plaintext"].as_str().unwrap_or("").as_bytes();
    let passphrase = fixture["passphrase"].as_str().unwrap_or("");
    let salt_hex = fixture["salt_hex"].as_str().unwrap_or("0102030405060708");
    let salt_vec = hex_decode(salt_hex)?;
    let mut salt = [0u8; 8];
    if salt_vec.len() == 8 {
        salt.copy_from_slice(&salt_vec);
    }

    let kdf_name = fixture["kdf"].as_str().unwrap_or("pbkdf2_sha256");
    let iterations = fixture["iterations"].as_u64().unwrap_or(10_000) as u32;
    let kdf = match kdf_name {
        "evp_bytes_to_key_md5" => OpenSslKdf::EvpBytesToKeyMd5,
        _ => OpenSslKdf::Pbkdf2Sha256 { iterations },
    };

    let raw_ct = encrypt_openssl_raw_with_salt(plaintext, passphrase, salt, kdf)?;
    let b64_ct = encrypt_openssl_base64_with_salt(plaintext, passphrase, salt, kdf)?;

    let (dec_raw, dec_salt) = decrypt_openssl_raw(&raw_ct, passphrase, kdf)?;
    let (dec_b64, _) = decrypt_openssl_base64(&b64_ct, passphrase, kdf)?;
    let dec_auto = decrypt_match_file_auto(b64_ct.as_bytes(), passphrase)?;

    let mut ok = dec_raw == plaintext
        && dec_salt == salt
        && dec_b64 == plaintext
        && dec_auto.plaintext == plaintext
        && dec_auto.was_base64;

    if let Some(exp_b64) = fixture
        .get("expected_salted_base64")
        .and_then(|v| v.as_str())
    {
        let exp_bytes = base64_decode(exp_b64)?;
        if raw_ct != exp_bytes {
            ok = false;
        }
    }

    // Wrong passphrase must fail
    if decrypt_openssl_raw(&raw_ct, "wrong-passphrase-xyz", kdf).is_ok() {
        ok = false;
    }

    let mut openssl_note = "pure-rust";
    if run_external_openssl
        && fixture
            .get("verify_live_openssl")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        let pass_arg = format!("pass:{passphrase}");
        let iter_arg = iterations.to_string();
        let (enc_args, dec_args): (Vec<&str>, Vec<&str>) = match kdf {
            OpenSslKdf::Pbkdf2Sha256 { .. } => (
                vec![
                    "enc",
                    "-aes-256-cbc",
                    "-pbkdf2",
                    "-iter",
                    &iter_arg,
                    "-md",
                    "sha256",
                    "-pass",
                    &pass_arg,
                ],
                vec![
                    "enc",
                    "-d",
                    "-aes-256-cbc",
                    "-pbkdf2",
                    "-iter",
                    &iter_arg,
                    "-md",
                    "sha256",
                    "-pass",
                    &pass_arg,
                ],
            ),
            OpenSslKdf::EvpBytesToKeyMd5 => (
                vec!["enc", "-aes-256-cbc", "-md", "md5", "-pass", &pass_arg],
                vec![
                    "enc",
                    "-d",
                    "-aes-256-cbc",
                    "-md",
                    "md5",
                    "-pass",
                    &pass_arg,
                ],
            ),
        };

        // Direction 1: real openssl encrypts -> fastlane-rs decrypts
        let ossl_ct = run_openssl_cmd(&enc_args, plaintext)?;
        let (rust_dec, _) = decrypt_openssl_raw(&ossl_ct, passphrase, kdf)?;
        if rust_dec != plaintext {
            ok = false;
        }

        // Direction 2: fastlane-rs encrypts -> real openssl decrypts
        let ossl_dec = run_openssl_cmd(&dec_args, &raw_ct)?;
        if ossl_dec != plaintext {
            ok = false;
        }
        openssl_note = "live-openssl-bidirectional";
    }

    Ok((
        ok,
        format!("kdf={kdf_name}, salt={salt_hex}, interop={openssl_note}"),
    ))
}

fn eval_mobileprovision(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let xml = fixture["plist_xml"].as_str().unwrap_or("");
    let cms_bytes = wrap_plist_in_cms_envelope(xml);
    let profile = parse_mobileprovision(&cms_bytes)?;

    let mut ok = true;
    if let Some(exp) = fixture.get("expected_uuid").and_then(|v| v.as_str()) {
        if profile.uuid != exp {
            ok = false;
        }
    }
    if let Some(exp) = fixture.get("expected_app_id_name").and_then(|v| v.as_str()) {
        if profile.app_id_name != exp {
            ok = false;
        }
    }
    if let Some(exp) = fixture
        .get("expected_expiration_date")
        .and_then(|v| v.as_str())
    {
        if profile.expiration_date != exp {
            ok = false;
        }
    }
    if let Some(exp_teams) = fixture
        .get("expected_team_identifier")
        .and_then(|v| v.as_array())
    {
        let exp_vec: Vec<String> = exp_teams
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if profile.team_identifier != exp_vec {
            ok = false;
        }
    }
    if let Some(exp_devs) = fixture
        .get("expected_provisioned_devices")
        .and_then(|v| v.as_array())
    {
        let exp_vec: Vec<String> = exp_devs
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if profile.provisioned_devices != exp_vec {
            ok = false;
        }
    }
    if let Some(exp_type) = fixture
        .get("expected_profile_type")
        .and_then(|v| v.as_str())
    {
        let actual_type = serde_json::to_value(profile.profile_type)?;
        if actual_type.as_str() != Some(exp_type) {
            ok = false;
        }
    }
    if let Some(exp_ent) = fixture
        .get("expected_entitlements")
        .and_then(|v| v.as_object())
    {
        let actual_ent = serde_json::to_value(&profile.entitlements)?;
        for (k, v) in exp_ent {
            if actual_ent.get(k) != Some(v) {
                ok = false;
            }
        }
    }

    Ok((
        ok,
        format!(
            "uuid={}, type={:?}, devices={}, entitlements={}",
            profile.uuid,
            profile.profile_type,
            profile.provisioned_devices.len(),
            profile.entitlements.len()
        ),
    ))
}

fn eval_metadata_validate(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let platform = fixture["platform"].as_str().unwrap_or("ios");
    let mut files = BTreeMap::new();
    if let Some(obj) = fixture.get("files").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                files.insert(k.clone(), s.to_string());
            } else if let Some(rep) = v.as_object() {
                let ch = rep
                    .get("repeat_char")
                    .and_then(|x| x.as_str())
                    .unwrap_or("a");
                let count = rep.get("count").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                files.insert(k.clone(), ch.repeat(count));
            }
        }
    }

    let report = match platform {
        "android" => {
            let meta = parse_android_metadata_map(&files);
            validate_android_metadata(&meta)
        }
        _ => {
            let meta = parse_ios_metadata_map(&files);
            validate_ios_metadata(&meta)
        }
    };

    let mut ok = true;
    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
        }
    }
    if let Some(exp_locales) = fixture
        .get("expected_locale_count")
        .and_then(|v| v.as_u64())
    {
        if report.locale_count != exp_locales as usize {
            ok = false;
        }
    }
    if let Some(exp_err_fields) = fixture
        .get("expected_error_fields")
        .and_then(|v| v.as_array())
    {
        let actual_fields: Vec<String> = report
            .errors
            .iter()
            .map(|e| format!("{}/{}", e.locale.as_deref().unwrap_or(""), e.field))
            .collect();
        let expected_fields: Vec<String> = exp_err_fields
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if actual_fields != expected_fields {
            return Ok((
                false,
                format!(
                    "error fields mismatch: got {actual_fields:?}, expected {expected_fields:?}"
                ),
            ));
        }
    }

    Ok((
        ok,
        format!(
            "platform={}, valid={}, locales={}, errors={}, warnings={}",
            report.platform,
            report.valid,
            report.locale_count,
            report.errors.len(),
            report.warnings.len()
        ),
    ))
}

fn eval_build_log_parse(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tool = match fixture["tool"].as_str().unwrap_or("xcodebuild") {
        "gradle" => BuildTool::Gradle,
        _ => BuildTool::Xcodebuild,
    };
    let log = fixture["log"].as_str().unwrap_or("");
    let report = parse_build_log(tool, log);
    let junit = report.to_junit_xml();

    let mut ok = true;
    if let Some(exp_ok) = fixture.get("expected_succeeded").and_then(|v| v.as_bool()) {
        if report.succeeded != Some(exp_ok) {
            ok = false;
        }
    }
    if let Some(n) = fixture.get("expected_errors").and_then(|v| v.as_u64()) {
        if report.errors.len() != n as usize {
            ok = false;
        }
    }
    if let Some(n) = fixture.get("expected_warnings").and_then(|v| v.as_u64()) {
        if report.warnings.len() != n as usize {
            ok = false;
        }
    }
    if let Some(n) = fixture.get("expected_total_tests").and_then(|v| v.as_u64()) {
        if report.total_tests != n as usize {
            ok = false;
        }
    }
    if let Some(n) = fixture
        .get("expected_total_failures")
        .and_then(|v| v.as_u64())
    {
        if report.total_failures != n as usize {
            ok = false;
        }
    }
    if let Some(n) = fixture
        .get("expected_total_skipped")
        .and_then(|v| v.as_u64())
    {
        if report.total_skipped != n as usize {
            ok = false;
        }
    }
    if let Some(subs) = fixture
        .get("expected_junit_contains")
        .and_then(|v| v.as_array())
    {
        for sub in subs {
            if let Some(s) = sub.as_str() {
                if !junit.contains(s) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "tool={:?}, errors={}, warnings={}, tests={} (failed={}, skipped={})",
            tool,
            report.errors.len(),
            report.warnings.len(),
            report.total_tests,
            report.total_failures,
            report.total_skipped
        ),
    ))
}

fn eval_dotenv_precedence(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut base_env = BTreeMap::new();
    if let Some(obj) = fixture.get("base_env").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                base_env.insert(k.clone(), s.to_string());
            }
        }
    }
    let mut files = BTreeMap::new();
    if let Some(obj) = fixture.get("files").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                files.insert(k.clone(), s.to_string());
            }
        }
    }
    let flavors: Vec<String> = fixture
        .get("flavors")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let resolved = load_fastlane_dotenv_from_map(&base_env, &files, &flavors)?;
    let mut checked = 0usize;
    if let Some(exp) = fixture.get("expected_env").and_then(|v| v.as_object()) {
        for (k, v) in exp {
            checked += 1;
            if resolved.get(k).map(String::as_str) != v.as_str() {
                return Ok((
                    false,
                    format!("env[{k}]={:?}, expected {:?}", resolved.get(k), v.as_str()),
                ));
            }
        }
    }
    Ok((true, format!("flavors={flavors:?}, checked={checked} keys")))
}

fn eval_stateful_testflight(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let p8_pem = fixture["private_key_pem"].as_str().unwrap_or("");
    let pub_pem = es256_public_key_pem_from_private(p8_pem)?;
    let chunk_size = fixture["chunk_size"].as_u64().unwrap_or(64) as usize;
    let payload_size = fixture["payload_size"].as_u64().unwrap_or(200) as usize;
    let payload: Vec<u8> = (0..payload_size)
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();

    let server = start_stateful_asc_mock(Some(pub_pem), chunk_size)?;
    let jwt = AppStoreConnectJwtConfig {
        key_id: fixture["key_id"].as_str().unwrap_or("KEY99").to_string(),
        issuer_id: fixture["issuer_id"]
            .as_str()
            .unwrap_or("ISS-99")
            .to_string(),
        issued_at: 1_700_000_000,
        ttl_seconds: 600,
        scope: Vec::new(),
    }
    .sign_es256_pem(p8_pem)?;

    let client = AppStoreConnectClient::new(server.base_url(), jwt);
    let res = client.run_chunked_testflight_upload(&ChunkedTestFlightUploadParams {
        bundle_id: fixture["bundle_id"]
            .as_str()
            .unwrap_or("com.example.ios")
            .to_string(),
        short_version: fixture["short_version"]
            .as_str()
            .unwrap_or("2.0.0")
            .to_string(),
        build_version: fixture["build_version"]
            .as_str()
            .unwrap_or("100")
            .to_string(),
        platform: "IOS".to_string(),
        file_name: fixture["file_name"]
            .as_str()
            .unwrap_or("MyApp.ipa")
            .to_string(),
        payload,
        beta_group_id: fixture
            .get("beta_group_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        whats_new: fixture
            .get("whats_new")
            .and_then(|v| v.as_str())
            .map(String::from),
        submit_for_review: fixture
            .get("submit_for_review")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    })?;
    let recorded = server.finish();

    let exp_chunks = fixture["expected_chunks"].as_u64().unwrap_or(1) as usize;
    let exp_reqs = fixture["expected_request_count"].as_u64().unwrap_or(0) as usize;
    let ok = res.chunks_uploaded == exp_chunks
        && res.total_bytes == payload_size
        && recorded.len() == exp_reqs
        && !res.build_id.is_empty()
        && res.file_sha256.len() == 64
        && res.file_md5.len() == 32;

    Ok((
        ok,
        format!(
            "chunks={}, bytes={}, http_calls={}, build_id={}, sha256={}..",
            res.chunks_uploaded,
            res.total_bytes,
            recorded.len(),
            res.build_id,
            &res.file_sha256[..12]
        ),
    ))
}

fn eval_stateful_google_play(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sa_json = serde_json::to_string(&fixture["service_account"])?;
    let sa = GoogleServiceAccountJson::from_json_str(&sa_json)?;
    let rsa_pub_pem = rs256_public_key_pem_from_private(&sa.private_key)?;
    let start_vc = fixture["starting_version_code"].as_i64().unwrap_or(500);
    let aab_size = fixture["aab_size"].as_u64().unwrap_or(256) as usize;
    let aab_bytes: Vec<u8> = (0..aab_size).map(|i| ((i * 19 + 7) & 0xff) as u8).collect();
    let expected_sha = hex_encode(&fastlane_rs_core::sha256(&aab_bytes));

    let server = start_stateful_gplay_mock(Some(rsa_pub_pem), start_vc)?;
    let oauth = sa.exchange_oauth_token(&server.base_url(), 1_700_000_000, 3600)?;

    let mut release_notes = BTreeMap::new();
    if let Some(obj) = fixture.get("release_notes").and_then(|v| v.as_object()) {
        for (lang, text) in obj {
            if let Some(s) = text.as_str() {
                release_notes.insert(lang.clone(), s.to_string());
            }
        }
    }

    let client = GooglePlayClient::new(server.base_url(), oauth.access_token);
    let res = client.run_binary_play_release(&PlayBinaryReleaseParams {
        package_name: fixture["package_name"]
            .as_str()
            .unwrap_or("com.example.android")
            .to_string(),
        track: fixture["track"]
            .as_str()
            .unwrap_or("production")
            .to_string(),
        aab_bytes,
        release: PlayTrackRelease {
            name: fixture["release_name"]
                .as_str()
                .unwrap_or("3.0.0")
                .to_string(),
            status: fixture["release_status"]
                .as_str()
                .unwrap_or("inProgress")
                .to_string(),
            version_codes: Vec::new(),
            release_notes,
            rollout_fraction: fixture
                .get("rollout_fraction")
                .and_then(|v| v.as_str())
                .map(String::from),
            in_app_update_priority: fixture
                .get("in_app_update_priority")
                .and_then(|v| v.as_u64())
                .and_then(|n| u8::try_from(n).ok()),
        },
    })?;
    let recorded = server.finish();

    let ok = res.committed
        && res.uploaded_version_code == start_vc
        && res.uploaded_sha256 == expected_sha
        && recorded.len() == 5
        && recorded[0].path == "/token"
        && recorded[4].path.ends_with(":commit");

    Ok((
        ok,
        format!(
            "oauth+4 Play calls verified, edit={}, vc={}, committed={}",
            res.edit_id, res.uploaded_version_code, res.committed
        ),
    ))
}

fn parse_mock_routes(fixture: &serde_json::Value) -> BTreeMap<(String, String), MockRouteResponse> {
    let mut routes = BTreeMap::new();
    if let Some(arr) = fixture.get("mock_routes").and_then(|v| v.as_array()) {
        for r in arr {
            let method = r["method"].as_str().unwrap_or("GET").to_string();
            let path = r["path"].as_str().unwrap_or("/").to_string();
            let status = r["status"].as_u64().unwrap_or(200) as u16;
            let body = r
                .get("response")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            routes.insert((method, path), MockRouteResponse::status_json(status, body));
        }
    }
    routes
}

fn verify_recorded_requests(
    recorded: &[fastlane_rs_core::RecordedRequest],
    expected: &[serde_json::Value],
    verify_es256_bearer: bool,
) -> (bool, String) {
    if recorded.len() != expected.len() {
        return (
            false,
            format!(
                "recorded {} HTTP requests, expected {}",
                recorded.len(),
                expected.len()
            ),
        );
    }

    let mut paths = Vec::new();
    for (idx, (rec, exp)) in recorded.iter().zip(expected.iter()).enumerate() {
        let exp_method = exp["method"].as_str().unwrap_or("");
        let exp_path = exp["path"].as_str().unwrap_or("");
        if rec.method != exp_method || rec.path != exp_path {
            return (
                false,
                format!(
                    "req[{idx}] {} {} != {} {}",
                    rec.method, rec.path, exp_method, exp_path
                ),
            );
        }
        if let Some(exp_auth_prefix) = exp.get("auth_prefix").and_then(|v| v.as_str()) {
            let actual_auth = rec
                .headers
                .get("authorization")
                .map(String::as_str)
                .unwrap_or("");
            if !actual_auth.starts_with(exp_auth_prefix) {
                return (
                    false,
                    format!("req[{idx}] missing Authorization prefix '{exp_auth_prefix}'"),
                );
            }
            if verify_es256_bearer {
                let token = actual_auth.trim_start_matches("Bearer ");
                match decode_jwt(token) {
                    Ok(decoded)
                        if decoded.header["alg"] == "ES256"
                            && decoded.claims["aud"] == "appstoreconnect-v1"
                            && decoded.signature_len == 64 => {}
                    _ => {
                        return (
                            false,
                            format!("req[{idx}] Authorization JWT failed ES256 validation"),
                        );
                    }
                }
            }
        }
        if let Some(exp_json) = exp.get("json_body") {
            if !exp_json.is_null() && rec.json_body.as_ref() != Some(exp_json) {
                return (
                    false,
                    format!(
                        "req[{idx}] body mismatch: got {:?}, expected {exp_json}",
                        rec.json_body
                    ),
                );
            }
        }
        paths.push(format!("{} {}", rec.method, rec.path));
    }

    (
        true,
        format!(
            "{} HTTP calls verified: [{}]",
            paths.len(),
            paths.join(", ")
        ),
    )
}

fn eval_http_mock(
    fixture: &serde_json::Value,
    is_testflight: bool,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let routes = parse_mock_routes(fixture);
    let server = RecordingMockServer::start(routes)?;

    let ff_src = fixture["fastfile"].as_str().unwrap_or("");
    let parsed = parse_fastfile(ff_src)?;
    let plat = fixture.get("platform").and_then(|v| v.as_str());
    let lane = fixture["lane"].as_str().unwrap_or("beta");

    let mut cfg = ExecutionConfig {
        dry_run: false,
        ..ExecutionConfig::default()
    };
    if is_testflight {
        cfg.asc_base_url = Some(server.base_url());
    } else {
        cfg.gplay_base_url = Some(server.base_url());
    }
    if let Some(env_obj) = fixture.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                cfg.env.insert(k.clone(), s.to_string());
            }
        }
    }

    let trace = execute_fastfile(&parsed, plat, lane, &cfg)?;
    let recorded = server.finish();

    if !trace.succeeded {
        return Ok((false, format!("lane execution failed: {:?}", trace.error)));
    }

    let expected_reqs = fixture["expected_requests"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    Ok(verify_recorded_requests(
        &recorded,
        &expected_reqs,
        is_testflight,
    ))
}

fn parse_macho_spec(arch: &str) -> (u32, u32) {
    match arch {
        "arm64e" => (MACHO_CPU_TYPE_ARM64, 2),
        "arm64" => (MACHO_CPU_TYPE_ARM64, 0),
        "x86_64" => (MACHO_CPU_TYPE_X86_64, 3),
        "armv7" => (MACHO_CPU_TYPE_ARM, 9),
        "i386" => (MACHO_CPU_TYPE_X86, 3),
        _ => (MACHO_CPU_TYPE_ARM64, 0),
    }
}

fn eval_ipa_inspect(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let app_name = fixture["app_bundle_name"].as_str().unwrap_or("App.app");
    let plist_xml = fixture["info_plist_xml"].as_str().unwrap_or("");
    let encode_as_bplist = fixture
        .get("encode_as_bplist00")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let plist_bytes = if encode_as_bplist {
        let val = parse_xml_plist_value(plist_xml)?;
        encode_bplist(&val)?
    } else {
        plist_xml.as_bytes().to_vec()
    };

    let mut zw = ZipWriter::new();
    zw.add_deflated(format!("Payload/{app_name}/Info.plist"), &plist_bytes);

    if let Some(prov_xml) = fixture.get("mobileprovision_xml").and_then(|v| v.as_str()) {
        let cms = wrap_plist_in_cms_envelope(prov_xml);
        zw.add_deflated(format!("Payload/{app_name}/embedded.mobileprovision"), &cms);
    }

    if let Some(exec_name) = fixture.get("executable_name").and_then(|v| v.as_str()) {
        let archs: Vec<&str> = fixture
            .get("macho_archs")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
            .unwrap_or_else(|| vec!["arm64"]);
        let macho = if archs.len() > 1 {
            let slices: Vec<(u32, u32)> = archs.iter().map(|a| parse_macho_spec(a)).collect();
            build_macho_fat(&slices)
        } else {
            let (ct, cs) = parse_macho_spec(archs.first().copied().unwrap_or("arm64"));
            build_macho_thin(ct, cs)
        };
        zw.add_stored(format!("Payload/{app_name}/{exec_name}"), &macho);
    }

    if let Some(pms) = fixture.get("privacy_manifests").and_then(|v| v.as_array()) {
        for pm in pms {
            let entry_path = pm["path"]
                .as_str()
                .unwrap_or("Payload/App.app/PrivacyInfo.xcprivacy");
            let xml = pm["xml"].as_str().unwrap_or("");
            let as_bp = pm
                .get("bplist00")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let raw = if as_bp {
                let pv = parse_xml_plist_value(xml)?;
                encode_bplist(&pv)?
            } else {
                xml.as_bytes().to_vec()
            };
            zw.add_deflated(entry_path.to_string(), &raw);
        }
    }

    let ipa = inspect_ipa_bytes(&zw.finish(), ZipLimits::default())?;
    let mut ok = true;
    if let Some(exp_pm_count) = fixture
        .get("expected_privacy_manifest_count")
        .and_then(|v| v.as_u64())
    {
        if ipa.privacy_manifests.len() != exp_pm_count as usize {
            ok = false;
        }
    }
    if let Some(exp_pm_valid) = fixture
        .get("expected_privacy_manifests_valid")
        .and_then(|v| v.as_bool())
    {
        let all_valid = ipa.privacy_manifests.iter().all(|m| m.valid);
        if all_valid != exp_pm_valid {
            ok = false;
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_privacy_issue_codes")
        .and_then(|v| v.as_array())
    {
        let actual_codes: Vec<&str> = ipa
            .privacy_manifests
            .iter()
            .flat_map(|m| m.issues.iter().map(|i| i.code.as_str()))
            .collect();
        for c in exp_codes {
            if let Some(cs) = c.as_str() {
                if !actual_codes.contains(&cs) {
                    ok = false;
                }
            }
        }
    }
    if let Some(exp) = fixture
        .get("expected_plist_format")
        .and_then(|v| v.as_str())
    {
        let actual = serde_json::to_value(ipa.info_plist_format)?;
        if actual.as_str() != Some(exp) {
            ok = false;
        }
    }
    if let Some(exp) = fixture.get("expected_bundle_id").and_then(|v| v.as_str()) {
        if ipa.bundle_identifier.as_deref() != Some(exp) {
            ok = false;
        }
    }
    if let Some(exp) = fixture
        .get("expected_short_version")
        .and_then(|v| v.as_str())
    {
        if ipa.short_version.as_deref() != Some(exp) {
            ok = false;
        }
    }
    if let Some(exp) = fixture
        .get("expected_build_version")
        .and_then(|v| v.as_str())
    {
        if ipa.build_version.as_deref() != Some(exp) {
            ok = false;
        }
    }
    if let Some(exp) = fixture.get("expected_macho_kind").and_then(|v| v.as_str()) {
        if ipa.macho_kind.as_deref() != Some(exp) {
            ok = false;
        }
    }
    if let Some(exp_archs) = fixture.get("expected_archs").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_archs
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if ipa.architectures != exp {
            ok = false;
        }
    }
    if let Some(exp_team) = fixture.get("expected_team_id").and_then(|v| v.as_str()) {
        let got = ipa
            .provisioning_profile
            .as_ref()
            .and_then(|p| p.team_identifier.first())
            .map(String::as_str);
        if got != Some(exp_team) {
            ok = false;
        }
    }
    if let Some(exp_pt) = fixture
        .get("expected_profile_type")
        .and_then(|v| v.as_str())
    {
        let got = ipa
            .provisioning_profile
            .as_ref()
            .and_then(|p| serde_json::to_value(p.profile_type).ok());
        if got.as_ref().and_then(serde_json::Value::as_str) != Some(exp_pt) {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "format={:?}, bundle={:?}, macho={:?} {:?}, profile={}",
            ipa.info_plist_format,
            ipa.bundle_identifier,
            ipa.macho_kind,
            ipa.architectures,
            ipa.provisioning_profile.is_some()
        ),
    ))
}

fn eval_android_archive_inspect(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let kind = fixture["archive_kind"].as_str().unwrap_or("aab");
    let manifest = ParsedAndroidManifest {
        package_name: fixture
            .get("package_name")
            .and_then(|v| v.as_str())
            .map(String::from),
        version_code: fixture.get("version_code").and_then(|v| v.as_i64()),
        version_name: fixture
            .get("version_name")
            .and_then(|v| v.as_str())
            .map(String::from),
        min_sdk_version: fixture.get("min_sdk_version").and_then(|v| v.as_i64()),
        target_sdk_version: fixture.get("target_sdk_version").and_then(|v| v.as_i64()),
        ..ParsedAndroidManifest::default()
    };

    let sig_v2 = fixture
        .get("include_apk_sig_block_v2")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut zw = ZipWriter::new().with_apk_sig_block_v2(sig_v2);

    if kind == "aab" {
        let proto_bytes = encode_android_proto_manifest(&manifest);
        zw.add_deflated("base/manifest/AndroidManifest.xml", &proto_bytes);
        if let Some(bt_ver) = fixture.get("bundletool_version").and_then(|v| v.as_str()) {
            let pb = encode_bundle_config_pb(bt_ver, &["**.so"]);
            zw.add_deflated("BundleConfig.pb", &pb);
        }
        if let Some(abis) = fixture.get("abis").and_then(|v| v.as_array()) {
            for a in abis {
                if let Some(s) = a.as_str() {
                    zw.add_stored(format!("base/lib/{s}/libapp.so"), b"\x7fELF");
                }
            }
        }
    } else {
        let axml_bytes = encode_android_axml_manifest(&manifest);
        zw.add_deflated("AndroidManifest.xml", &axml_bytes);
        if let Some(abis) = fixture.get("abis").and_then(|v| v.as_array()) {
            for a in abis {
                if let Some(s) = a.as_str() {
                    zw.add_stored(format!("lib/{s}/libapp.so"), b"\x7fELF");
                }
            }
        }
    }

    if fixture
        .get("include_rsa_signature")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        zw.add_stored("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n");
        zw.add_stored("META-INF/CERT.SF", b"Signature-Version: 1.0\n");
        zw.add_stored("META-INF/CERT.RSA", &[0x30, 0x82, 0x01, 0x00]);
    }

    let rep = inspect_android_archive_bytes(&zw.finish(), ZipLimits::default())?;
    let mut ok = true;
    if let Some(exp) = fixture
        .get("expected_manifest_format")
        .and_then(|v| v.as_str())
    {
        if serde_json::to_value(rep.manifest_format)?.as_str() != Some(exp) {
            ok = false;
        }
    }
    if rep.package_name != manifest.package_name
        || rep.version_code != manifest.version_code
        || rep.version_name != manifest.version_name
        || rep.min_sdk_version != manifest.min_sdk_version
        || rep.target_sdk_version != manifest.target_sdk_version
    {
        ok = false;
    }
    if let Some(exp_signed) = fixture.get("expected_signed").and_then(|v| v.as_bool()) {
        if rep.signing.is_signed != exp_signed {
            ok = false;
        }
    }
    if let Some(exp_abis) = fixture.get("expected_abis").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_abis
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if rep.native_abis != exp {
            ok = false;
        }
    }
    if let Some(exp_bt) = fixture
        .get("expected_bundletool_version")
        .and_then(|v| v.as_str())
    {
        if rep
            .bundle_config
            .as_ref()
            .and_then(|b| b.bundletool_version.as_deref())
            != Some(exp_bt)
        {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "kind={:?}, manifest={:?}, pkg={:?}, vc={:?}, signed={}, abis={:?}",
            rep.kind,
            rep.manifest_format,
            rep.package_name,
            rep.version_code,
            rep.signing.is_signed,
            rep.native_abis
        ),
    ))
}

fn eval_archive_security(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let trav_path = fixture["traversal_entry"]
        .as_str()
        .unwrap_or("../../etc/passwd");
    let mut zw_trav = ZipWriter::new();
    zw_trav.add_stored(trav_path, b"evil");
    let trav_rejected = inspect_ipa_bytes(&zw_trav.finish(), ZipLimits::default())
        .is_err_and(|e| e.to_string().contains("path traversal"));

    let bomb_bytes = fixture["bomb_uncompressed_bytes"]
        .as_u64()
        .unwrap_or(524_288) as usize;
    let cap_bytes = fixture["limit_bytes"].as_u64().unwrap_or(65_536) as usize;
    let mut zw_bomb = ZipWriter::new();
    zw_bomb.add_deflated("Payload/App.app/Info.plist", &vec![b'0'; bomb_bytes]);
    let limits = ZipLimits {
        max_total_uncompressed_bytes: cap_bytes,
        max_entry_uncompressed_bytes: cap_bytes,
        max_entries: 100,
        max_compression_ratio: 50,
    };
    let bomb_rejected = inspect_ipa_bytes(&zw_bomb.finish(), limits)
        .is_err_and(|e| e.to_string().contains("ZIP bomb"));

    let corrupt_rejected = inspect_ipa_bytes(b"not-a-zip-archive", ZipLimits::default()).is_err();

    let ok = trav_rejected && bomb_rejected && corrupt_rejected;
    Ok((
        ok,
        format!(
            "traversal_rejected={trav_rejected}, zip_bomb_rejected={bomb_rejected}, corrupt_rejected={corrupt_rejected}"
        ),
    ))
}

fn eval_stateful_testflight_full(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let page_size = fixture["page_size"].as_u64().unwrap_or(1) as usize;
    let beta_groups: Vec<(String, String, bool)> = fixture["beta_groups"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|g| {
                    (
                        g["id"].as_str().unwrap_or("").to_string(),
                        g["name"].as_str().unwrap_or("").to_string(),
                        g["is_internal"].as_bool().unwrap_or(false),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let seeded_builds: Vec<AscMockSeedBuild> = fixture["seeded_builds"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|b| {
                    let mut localizations = BTreeMap::new();
                    if let Some(obj) = b.get("localizations").and_then(|v| v.as_object()) {
                        for (k, v) in obj {
                            if let Some(s) = v.as_str() {
                                localizations.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                    AscMockSeedBuild {
                        id: b["id"].as_str().unwrap_or("").to_string(),
                        version: b["version"].as_str().unwrap_or("").to_string(),
                        expired: b["expired"].as_bool().unwrap_or(false),
                        localizations,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let transient_faults: Vec<TransientFault> = fixture
        .get("transient_faults")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let server = start_stateful_asc_mock_with_config(AscMockConfig {
        expected_public_key_pem: None,
        chunk_size: 64,
        page_size,
        beta_groups,
        seeded_builds,
        transient_faults,
        ..AscMockConfig::default()
    })?;

    let client = AppStoreConnectClient::new(server.base_url(), "mock-asc-token").with_retry_policy(
        RetryPolicy {
            max_retries: 4,
            base_backoff_ms: 1,
            max_backoff_ms: 10,
            honor_retry_after: true,
            retry_statuses: vec![429, 503],
        },
    );

    let external_groups: Vec<String> = fixture["external_groups"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let mut localized_whats_new = BTreeMap::new();
    if let Some(obj) = fixture
        .get("localized_whats_new")
        .and_then(|v| v.as_object())
    {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                localized_whats_new.insert(k.clone(), s.to_string());
            }
        }
    }

    let res = client.run_full_testflight_release(&FullTestFlightReleaseParams {
        bundle_id: fixture["bundle_id"]
            .as_str()
            .unwrap_or("com.example.ios")
            .to_string(),
        build_version: fixture["build_version"]
            .as_str()
            .unwrap_or("100")
            .to_string(),
        external_groups,
        localized_whats_new,
        distribute_external: fixture["distribute_external"].as_bool().unwrap_or(false),
        expire_previous_builds: fixture["expire_previous_builds"].as_bool().unwrap_or(false),
    })?;
    let _recorded = server.finish();

    let mut ok = true;
    if let Some(exp) = fixture
        .get("expected_assigned_groups")
        .and_then(|v| v.as_array())
    {
        let e: Vec<String> = exp
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if res.assigned_group_ids != e {
            ok = false;
        }
    }
    if let Some(exp) = fixture
        .get("expected_synced_locales")
        .and_then(|v| v.as_array())
    {
        let e: Vec<String> = exp
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if res.synced_locales != e {
            ok = false;
        }
    }
    if let Some(exp) = fixture
        .get("expected_expired_builds")
        .and_then(|v| v.as_array())
    {
        let e: Vec<String> = exp
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if res.expired_build_ids != e {
            ok = false;
        }
    }
    if let Some(exp_pages) = fixture
        .get("expected_pages_fetched")
        .and_then(|v| v.as_u64())
    {
        if res.pages_fetched != exp_pages as usize {
            ok = false;
        }
    }
    if let Some(exp_retries) = fixture.get("expected_retries").and_then(|v| v.as_u64()) {
        if res.total_retries != exp_retries as usize {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "groups={:?}, locales={:?}, expired={:?}, pages={}, retries={}",
            res.assigned_group_ids,
            res.synced_locales,
            res.expired_build_ids,
            res.pages_fetched,
            res.total_retries
        ),
    ))
}

fn eval_stateful_google_play_full(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut seeded_tracks = BTreeMap::new();
    if let Some(obj) = fixture.get("seeded_tracks").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            seeded_tracks.insert(k.clone(), v.clone());
        }
    }
    let transient_faults: Vec<TransientFault> = fixture
        .get("transient_faults")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let server = start_stateful_gplay_mock_with_config(GplayMockConfig {
        expected_rsa_public_key_pem: None,
        starting_version_code: 500,
        seeded_tracks,
        seeded_inapp_products: BTreeMap::new(),
        transient_faults,
    })?;
    let client =
        GooglePlayClient::new(server.base_url(), "ya29.mock").with_retry_policy(RetryPolicy {
            max_retries: 4,
            base_backoff_ms: 1,
            max_backoff_ms: 10,
            honor_retry_after: true,
            retry_statuses: vec![429, 503],
        });

    let pkg = fixture["package_name"]
        .as_str()
        .unwrap_or("com.example.android")
        .to_string();
    let mut notes = BTreeMap::new();
    if let Some(obj) = fixture.get("release_notes").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                notes.insert(k.clone(), s.to_string());
            }
        }
    }

    let mut statuses = Vec::new();
    let mut total_http_retries = 0usize;
    let mut total_conflict_retries = 0usize;

    if let Some(steps) = fixture.get("operations").and_then(|v| v.as_array()) {
        for op in steps {
            let op_type = op["op"].as_str().unwrap_or("promote");
            let prio = op
                .get("in_app_update_priority")
                .and_then(|v| v.as_u64())
                .and_then(|n| u8::try_from(n).ok());
            let res = if op_type == "rollout" {
                client.update_staged_rollout(&PlayStagedRolloutUpdateParams {
                    package_name: pkg.clone(),
                    track: op["track"].as_str().unwrap_or("production").to_string(),
                    new_user_fraction: op["user_fraction"].as_str().unwrap_or("1.0").to_string(),
                    release_name: op
                        .get("release_name")
                        .and_then(|v| v.as_str())
                        .map(String::from),
                    in_app_update_priority: prio,
                    release_notes: notes.clone(),
                })?
            } else {
                client.promote_track(&PlayPromoteTrackParams {
                    package_name: pkg.clone(),
                    from_track: op["from_track"].as_str().unwrap_or("internal").to_string(),
                    to_track: op["to_track"].as_str().unwrap_or("beta").to_string(),
                    release_name: op["release_name"].as_str().unwrap_or("1.0").to_string(),
                    status: op["status"].as_str().unwrap_or("completed").to_string(),
                    version_codes: Vec::new(),
                    rollout_fraction: op
                        .get("user_fraction")
                        .and_then(|v| v.as_str())
                        .map(String::from),
                    in_app_update_priority: prio,
                    release_notes: notes.clone(),
                })?
            };
            statuses.push(res.final_status);
            total_http_retries += res.http_retries;
            total_conflict_retries += res.conflict_retries;
        }
    }
    let _recorded = server.finish();

    let mut ok = true;
    if let Some(exp) = fixture.get("expected_statuses").and_then(|v| v.as_array()) {
        let e: Vec<String> = exp
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if statuses != e {
            ok = false;
        }
    }
    if let Some(exp_hr) = fixture
        .get("expected_http_retries")
        .and_then(|v| v.as_u64())
    {
        if total_http_retries != exp_hr as usize {
            ok = false;
        }
    }
    if let Some(exp_cr) = fixture
        .get("expected_conflict_retries")
        .and_then(|v| v.as_u64())
    {
        if total_conflict_retries != exp_cr as usize {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "statuses={statuses:?}, http_retries={total_http_retries}, conflict_retries={total_conflict_retries}"
        ),
    ))
}

fn eval_fastfile_imports(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut files = BTreeMap::new();
    if let Some(obj) = fixture.get("files").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                files.insert(k.clone(), s.to_string());
            }
        }
    }
    let entry = fixture["entry"].as_str().unwrap_or("Fastfile");
    let ff = parse_fastfile_with_imports(entry, &files)?;
    let trace = execute_fastfile(
        &ff,
        fixture.get("platform").and_then(|v| v.as_str()),
        fixture["lane"].as_str().unwrap_or("beta"),
        &ExecutionConfig {
            dry_run: true,
            ..ExecutionConfig::default()
        },
    )?;

    let actual_steps: Vec<String> = trace.steps.iter().map(|s| s.action.clone()).collect();
    let expected_steps: Vec<String> = fixture["expected_steps"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    // Verify circular import rejection
    let mut cycle_files = BTreeMap::new();
    if let Some(obj) = fixture.get("cycle_files").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                cycle_files.insert(k.clone(), s.to_string());
            }
        }
    }
    let cycle_rejected = matches!(
        parse_fastfile_with_imports("Fastfile", &cycle_files),
        Err(FastlaneError::CyclicImport { .. })
    );

    // Verify traversal escape rejection
    let mut escape_files = BTreeMap::new();
    if let Some(obj) = fixture.get("escape_files").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                escape_files.insert(k.clone(), s.to_string());
            }
        }
    }
    let escape_rejected = matches!(
        parse_fastfile_with_imports("Fastfile", &escape_files),
        Err(FastlaneError::ImportPathError { .. })
    );

    let ok = actual_steps == expected_steps && cycle_rejected && escape_rejected;
    Ok((
        ok,
        format!(
            "steps={actual_steps:?}, cycle_rejected={cycle_rejected}, escape_rejected={escape_rejected}"
        ),
    ))
}

fn eval_build_cmd_argv(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut ok = true;
    let mut summary = Vec::new();
    if let Some(cases) = fixture.get("commands").and_then(|v| v.as_array()) {
        for case in cases {
            let tool = case["tool"].as_str().unwrap_or("gym");
            let mut kwargs = BTreeMap::new();
            if let Some(obj) = case.get("kwargs").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    kwargs.insert(k.clone(), json_to_value(v));
                }
            }
            let compiled = match tool {
                "scan" => compile_scan_command(&kwargs)?,
                "gradle" => compile_gradle_command(&kwargs)?,
                _ => compile_gym_command(&kwargs)?,
            };
            let exp_prog = case["expected_program"].as_str().unwrap_or("");
            let exp_args: Vec<String> = case["expected_args"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            if compiled.program != exp_prog || compiled.args != exp_args {
                ok = false;
            }
            if let Some(exp_export) = case.get("expected_export_args").and_then(|v| v.as_array()) {
                let e: Vec<String> = exp_export
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(String::from)
                    .collect();
                if compiled.export_args != e {
                    ok = false;
                }
            }
            summary.push(format!(
                "{tool} -> {} ({} args)",
                compiled.program,
                compiled.args.len()
            ));
        }
    }
    Ok((ok, summary.join("; ")))
}

fn eval_cobertura_junit_agg(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut junit_reports = Vec::new();
    if let Some(arr) = fixture.get("junit_xmls").and_then(|v| v.as_array()) {
        for x in arr {
            if let Some(s) = x.as_str() {
                junit_reports.push(parse_junit_xml(s)?);
            }
        }
    }
    let agg_junit = aggregate_junit_reports(&junit_reports);

    let mut cob_reports = Vec::new();
    if let Some(arr) = fixture.get("cobertura_xmls").and_then(|v| v.as_array()) {
        for x in arr {
            if let Some(s) = x.as_str() {
                cob_reports.push(parse_cobertura_xml(s)?);
            }
        }
    }
    let agg_cob = aggregate_cobertura_reports(&cob_reports);

    let ok = agg_junit.total_tests
        == fixture["expected_total_tests"].as_u64().unwrap_or(0) as usize
        && agg_junit.total_failures
            == fixture["expected_total_failures"].as_u64().unwrap_or(0) as usize
        && agg_junit.total_skipped
            == fixture["expected_total_skipped"].as_u64().unwrap_or(0) as usize
        && agg_cob.lines_covered
            == fixture["expected_lines_covered"].as_u64().unwrap_or(0) as usize
        && agg_cob.lines_valid == fixture["expected_lines_valid"].as_u64().unwrap_or(0) as usize
        && agg_cob.line_rate_pct_x100
            == fixture["expected_line_rate_pct_x100"].as_u64().unwrap_or(0);

    Ok((
        ok,
        format!(
            "junit={}/{} passed (fail={}, skip={}), cobertura={}/{} lines ({:.2}%)",
            agg_junit.total_passed,
            agg_junit.total_tests,
            agg_junit.total_failures,
            agg_junit.total_skipped,
            agg_cob.lines_covered,
            agg_cob.lines_valid,
            (agg_cob.line_rate_pct_x100 as f64) / 100.0
        ),
    ))
}

fn eval_pbxproj_mutation(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut content = fixture["pbxproj"].as_str().unwrap_or("").to_string();
    let mut total_changes = 0usize;

    if let Some(ops) = fixture.get("operations").and_then(|v| v.as_array()) {
        for op in ops {
            let filter = PbxFilter {
                target: op.get("target").and_then(|v| v.as_str()).map(String::from),
                build_configuration: op
                    .get("build_configuration")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                include_project_level: false,
            };
            match op["op"].as_str().unwrap_or("") {
                "increment_version_number" => {
                    let upd = if let Some(v) = op.get("version_number").and_then(|v| v.as_str()) {
                        VersionUpdate::Set(v.to_string())
                    } else {
                        parse_version_update(
                            op.get("bump_type")
                                .and_then(|v| v.as_str())
                                .unwrap_or("patch"),
                        )
                    };
                    let res = increment_pbxproj_version_number(&content, upd, &filter)?;
                    total_changes += res.changes.len();
                    content = res.content;
                }
                "increment_build_number" => {
                    let upd = if let Some(b) = op.get("build_number").and_then(|v| v.as_str()) {
                        BuildNumberUpdate::Set(b.to_string())
                    } else {
                        BuildNumberUpdate::Increment
                    };
                    let res = increment_pbxproj_build_number(&content, upd, &filter)?;
                    total_changes += res.changes.len();
                    content = res.content;
                }
                "update_app_identifier" => {
                    let bid = op["bundle_id"].as_str().unwrap_or("");
                    let res = update_pbxproj_app_identifier(&content, bid, &filter)?;
                    total_changes += res.changes.len();
                    content = res.content;
                }
                "update_code_signing_settings" => {
                    let upd = CodeSigningUpdate {
                        code_sign_style: op
                            .get("code_sign_style")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                        team_id: op.get("team_id").and_then(|v| v.as_str()).map(String::from),
                        profile_name: op
                            .get("profile_name")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                        code_sign_identity: op
                            .get("code_sign_identity")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                        bundle_identifier: op
                            .get("bundle_identifier")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                    };
                    let res = update_pbxproj_code_signing(&content, &upd, &filter)?;
                    total_changes += res.changes.len();
                    content = res.content;
                }
                other => return Err(format!("unknown pbxproj op '{other}'").into()),
            }
        }
    }

    let mut ok = true;
    let mut notes = vec![format!("changes={total_changes}")];

    if let Some(comments) = fixture
        .get("expected_preserved_comments")
        .and_then(|v| v.as_array())
    {
        for c in comments {
            if let Some(cs) = c.as_str() {
                if !content.contains(cs) {
                    ok = false;
                    notes.push(format!("lost comment '{cs}'"));
                }
            }
        }
    }

    let summary = inspect_pbxproj(&content)?;
    if let Some(exp_cfgs) = fixture.get("expected_configs").and_then(|v| v.as_object()) {
        for (target_cfg_key, expected_settings) in exp_cfgs {
            let (t_name, c_name) = target_cfg_key.split_once('/').unwrap_or(("", ""));
            let found = summary
                .targets
                .iter()
                .find(|t| t.name == t_name)
                .and_then(|t| t.configurations.iter().find(|c| c.name == c_name));
            let Some(cfg) = found else {
                ok = false;
                notes.push(format!("missing {target_cfg_key}"));
                continue;
            };
            if let Some(obj) = expected_settings.as_object() {
                for (k, v) in obj {
                    let exp = v.as_str().unwrap_or("");
                    let act = cfg.build_settings.get(k).map(String::as_str).unwrap_or("");
                    if act != exp {
                        ok = false;
                        notes.push(format!("{target_cfg_key}.{k}='{act}'!='{exp}'"));
                    }
                }
            }
        }
    }

    Ok((ok, notes.join(", ")))
}

fn eval_x509_parse(
    fixture: &serde_json::Value,
    run_external_openssl: bool,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let spec: TestX509Spec = serde_json::from_value(fixture["cert_spec"].clone())?;
    let der = build_x509_cert_der(&spec);
    let pem = x509_der_to_pem(&der);

    let parsed_der = parse_x509_der(&der)?;
    let parsed_pem = parse_x509_pem(&pem)?;

    let mut ok = parsed_der == parsed_pem
        && parsed_der.version == fixture["expected_version"].as_u64().unwrap_or(0) as u8
        && parsed_der.serial_number == fixture["expected_serial"].as_str().unwrap_or("")
        && parsed_der.subject_cn.as_deref() == fixture["expected_subject_cn"].as_str()
        && parsed_der.subject_ou.as_deref() == fixture["expected_subject_ou"].as_str()
        && parsed_der.not_before == fixture["expected_not_before"].as_str().unwrap_or("")
        && parsed_der.not_after == fixture["expected_not_after"].as_str().unwrap_or("")
        && parsed_der.sha1_fingerprint.len() == 40
        && parsed_der.sha256_fingerprint.len() == 64;

    let mut openssl_note = "openssl=skipped".to_string();
    if run_external_openssl {
        if let Ok(mut child) = ProcessCommand::new("openssl")
            .args([
                "x509",
                "-inform",
                "DER",
                "-noout",
                "-fingerprint",
                "-sha256",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&der);
            }
            if let Ok(out) = child.wait_with_output() {
                if out.status.success() {
                    let txt = String::from_utf8_lossy(&out.stdout);
                    let hex_fp: String = txt
                        .split_once('=')
                        .map(|(_, r)| r.replace(':', "").trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if hex_fp == parsed_der.sha256_fingerprint {
                        openssl_note = "openssl-x509=verified".to_string();
                    } else {
                        ok = false;
                        openssl_note = format!("openssl-fp-mismatch({hex_fp})");
                    }
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "v{} serial={} OU={:?} sha1={}.. ({openssl_note})",
            parsed_der.version,
            parsed_der.serial_number,
            parsed_der.subject_ou,
            &parsed_der.sha1_fingerprint[..10]
        ),
    ))
}

fn eval_signing_verify(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let spec: TestX509Spec = serde_json::from_value(fixture["cert_spec"].clone())?;
    let der = build_x509_cert_der(&spec);
    let cert = parse_x509_der(&der)?;

    let embed_cert = fixture["embed_cert_in_profile"].as_bool().unwrap_or(true);
    let embedded_der = if embed_cert {
        der.clone()
    } else {
        let mut other = spec.clone();
        other.serial_bytes = fixture
            .get("other_profile_cert_serial")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|n| n.as_u64().map(|x| x as u8))
                    .collect()
            })
            .unwrap_or_else(|| vec![9, 9, 9]);
        build_x509_cert_der(&other)
    };
    let embedded_b64 = base64_encode(&embedded_der);

    let profile_name = fixture["profile_name"].as_str().unwrap_or("Profile");
    let team_id = fixture["profile_team_id"].as_str().unwrap_or("TEAM123456");
    let app_id = fixture["profile_app_identifier"]
        .as_str()
        .unwrap_or("TEAM123456.com.example.app");
    let exp_date = fixture["profile_expiration"]
        .as_str()
        .unwrap_or("2027-01-01T00:00:00Z");
    let gta = fixture["profile_get_task_allow"].as_bool().unwrap_or(false);
    let aps = fixture["profile_aps_environment"]
        .as_str()
        .unwrap_or("production");
    let devices_xml: String = fixture
        .get("profile_devices")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str())
                .map(|d| format!("<string>{d}</string>"))
                .collect::<Vec<_>>()
                .join("")
        })
        .unwrap_or_default();
    let devices_section = if devices_xml.is_empty() {
        String::new()
    } else {
        format!("<key>ProvisionedDevices</key><array>{devices_xml}</array>")
    };

    let plist_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
        <key>UUID</key><string>11112222-3333-4444-5555-666677778888</string>\
        <key>Name</key><string>{profile_name}</string>\
        <key>AppIDName</key><string>{profile_name}</string>\
        <key>TeamIdentifier</key><array><string>{team_id}</string></array>\
        <key>ExpirationDate</key><date>{exp_date}</date>\
        <key>DeveloperCertificates</key><array><data>{embedded_b64}</data></array>\
        {devices_section}\
        <key>Entitlements</key><dict>\
            <key>application-identifier</key><string>{app_id}</string>\
            <key>aps-environment</key><string>{aps}</string>\
            <key>get-task-allow</key>{}\
        </dict></dict></plist>",
        if gta { "<true/>" } else { "<false/>" }
    );
    let profile = parse_mobileprovision(&wrap_plist_in_cms_envelope(&plist_xml))?;

    let exp_type = match fixture
        .get("expected_profile_type")
        .and_then(|v| v.as_str())
    {
        Some("development") => Some(ProvisioningProfileType::Development),
        Some("ad_hoc") => Some(ProvisioningProfileType::AdHoc),
        Some("app_store") => Some(ProvisioningProfileType::AppStore),
        Some("enterprise") => Some(ProvisioningProfileType::Enterprise),
        _ => None,
    };
    let now_unix = parse_iso8601_utc_to_unix(
        fixture["now_iso"]
            .as_str()
            .unwrap_or("2026-06-15T12:00:00Z"),
    )?;
    let opts = SigningVerifyOptions {
        expected_bundle_id: fixture
            .get("expected_bundle_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        expected_team_id: fixture
            .get("expected_team_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        expected_aps_environment: fixture
            .get("expected_aps_environment")
            .and_then(|v| v.as_str())
            .map(String::from),
        expected_profile_type: exp_type,
        now_unix,
    };

    let report = verify_signing_identity(&cert, &profile, &opts);
    let actual_codes: Vec<String> = report.errors.iter().map(|e| e.code.clone()).collect();
    let expected_codes: Vec<String> = fixture["expected_error_codes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let ok = report.valid == fixture["expected_valid"].as_bool().unwrap_or(false)
        && report.matched_cert_in_profile
            == fixture["expected_matched_cert"].as_bool().unwrap_or(false)
        && expected_codes.iter().all(|c| actual_codes.contains(c))
        && actual_codes.len() == expected_codes.len();

    Ok((
        ok,
        format!(
            "valid={} matched={} codes={actual_codes:?}",
            report.valid, report.matched_cert_in_profile
        ),
    ))
}

fn eval_deliver_preflight(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let platform = fixture["platform"].as_str().unwrap_or("ios");
    let mut meta_files = BTreeMap::new();
    if let Some(obj) = fixture.get("metadata_files").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                meta_files.insert(k.clone(), s.to_string());
            }
        }
    }

    let mut shots = BTreeMap::new();
    if let Some(arr) = fixture.get("screenshots").and_then(|v| v.as_array()) {
        for item in arr {
            let path = item["path"].as_str().unwrap_or("en-US/1.png").to_string();
            let fmt = item["format"].as_str().unwrap_or("png");
            let w = item["width"].as_u64().unwrap_or(1290) as u32;
            let h = item["height"].as_u64().unwrap_or(2796) as u32;
            let bytes = if fmt == "jpeg" {
                build_minimal_jpeg(
                    w as u16,
                    h as u16,
                    item["progressive"].as_bool().unwrap_or(false),
                )
            } else {
                build_minimal_png(
                    w,
                    h,
                    item["color_type"].as_u64().unwrap_or(2) as u8,
                    item["with_trns"].as_bool().unwrap_or(false),
                )
            };
            shots.insert(path, bytes);
        }
    }

    let (report, html) = if platform == "android" {
        let meta = parse_android_metadata_map(&meta_files);
        let rep = preflight_android_supply(&meta, &shots);
        let preview = render_deliver_html_preview(&rep, None, Some(&meta));
        (rep, preview)
    } else {
        let meta = parse_ios_metadata_map(&meta_files);
        let rep = preflight_ios_deliver(&meta, &shots);
        let preview = render_deliver_html_preview(&rep, Some(&meta), None);
        (rep, preview)
    };

    let mut ok = report.valid == fixture["expected_valid"].as_bool().unwrap_or(false)
        && report.metadata.errors.len()
            == fixture["expected_metadata_errors"].as_u64().unwrap_or(0) as usize
        && report.screenshot_errors.len()
            == fixture["expected_screenshot_errors"].as_u64().unwrap_or(0) as usize;

    if let Some(slots) = fixture.get("expected_slots").and_then(|v| v.as_object()) {
        for (p, exp) in slots {
            let found = report
                .screenshots
                .iter()
                .find(|s| &s.path == p)
                .and_then(|s| s.detected_slot.as_deref());
            if found != exp.as_str() {
                ok = false;
            }
        }
    }

    let all_err_text: String = report
        .metadata
        .errors
        .iter()
        .chain(report.screenshot_errors.iter())
        .map(|e| e.message.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if let Some(subs) = fixture
        .get("expected_error_substrings")
        .and_then(|v| v.as_array())
    {
        for s in subs {
            if let Some(sub) = s.as_str() {
                if !all_err_text.contains(sub) {
                    ok = false;
                }
            }
        }
    }

    if let Some(contains) = fixture
        .get("expected_html_contains")
        .and_then(|v| v.as_array())
    {
        for c in contains {
            if let Some(sub) = c.as_str() {
                if !html.contains(sub) {
                    ok = false;
                }
            }
        }
    }

    if let Some(forbids) = fixture
        .get("expected_html_forbids")
        .and_then(|v| v.as_array())
    {
        for f in forbids {
            if let Some(sub) = f.as_str() {
                if html.contains(sub) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "platform={platform} valid={} meta_err={} shot_err={} html={}B",
            report.valid,
            report.metadata.errors.len(),
            report.screenshot_errors.len(),
            html.len()
        ),
    ))
}

fn eval_changelog_commits(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let commits: Vec<GitCommit> = serde_json::from_value(fixture["commits"].clone())?;

    let excl = format_changelog_from_commits(
        &commits,
        &ChangelogOptions {
            pretty: "- [%h] %s (%an)".to_string(),
            merge_commit_filtering: MergeCommitFiltering::ExcludeMerges,
            ..ChangelogOptions::default()
        },
    );
    let incl = format_changelog_from_commits(&commits, &ChangelogOptions::default());
    let only = format_changelog_from_commits(
        &commits,
        &ChangelogOptions {
            merge_commit_filtering: MergeCommitFiltering::OnlyIncludeMerges,
            ..ChangelogOptions::default()
        },
    );

    let ff = parse_fastfile(fixture["fastfile"].as_str().unwrap_or(""))?;
    let trace = execute_fastfile(&ff, Some("ios"), "notes", &ExecutionConfig::default())?;
    let ctx_cl = trace
        .lane_context
        .get("FL_CHANGELOG")
        .and_then(Value::as_str)
        .unwrap_or("");
    let ret_cl = trace
        .return_value
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or("");

    let exp_excl = fixture["expected_exclude_merges"].as_str().unwrap_or("");
    let exp_incl = fixture["expected_include_merges"].as_str().unwrap_or("");
    let exp_only = fixture["expected_only_merges"].as_str().unwrap_or("");

    let ok = excl == exp_excl
        && incl == exp_incl
        && only == exp_only
        && ctx_cl == exp_excl
        && ret_cl == exp_excl;

    Ok((
        ok,
        format!(
            "excl_lines={} incl_lines={} only_lines={} fl_changelog_matched={}",
            excl.lines().count(),
            incl.lines().count(),
            only.lines().count(),
            ctx_cl == exp_excl
        ),
    ))
}

fn eval_lane_return_and_ci(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ff = parse_fastfile(fixture["fastfile"].as_str().unwrap_or(""))?;
    let exp_ret = fixture["expected_return_value"].as_str().unwrap_or("");
    let mut ok = true;
    let mut checked = 0usize;

    if let Some(cases) = fixture.get("ci_env_cases").and_then(|v| v.as_array()) {
        for c in cases {
            let mut env = BTreeMap::new();
            if let Some(obj) = c.get("env").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        env.insert(k.clone(), s.to_string());
                    }
                }
            }
            let exp_ci = c["expected_is_ci"].as_bool().unwrap_or(false);
            let exp_ch = c["expected_channel"].as_str().unwrap_or("");
            if is_ci_env(&env) != exp_ci {
                ok = false;
            }
            let cfg = ExecutionConfig {
                dry_run: true,
                env,
                ..ExecutionConfig::default()
            };
            let trace = execute_fastfile(&ff, Some("ios"), "deploy", &cfg)?;
            if trace.return_value.as_ref().and_then(Value::as_str) != Some(exp_ret) {
                ok = false;
            }
            let msg_ok = trace.steps.iter().any(|s| {
                s.action == "UI.message"
                    && s.detail
                        .as_deref()
                        .is_some_and(|d| d.contains(exp_ch) && d.contains(exp_ret))
            });
            if !msg_ok {
                ok = false;
            }
            checked += 1;
        }
    }

    Ok((ok, format!("ci_cases={checked} return_value={exp_ret}")))
}

fn eval_slack_live_webhook(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut routes = BTreeMap::new();
    routes.insert(
        (
            "POST".to_string(),
            "/services/T00/B00/SECRET_TOK".to_string(),
        ),
        MockRouteResponse {
            status_code: 200,
            body: "ok".to_string(),
            content_type: "text/plain".to_string(),
            headers: BTreeMap::new(),
        },
    );
    let server = RecordingMockServer::start(routes)?;
    let webhook_url = format!("{}/services/T00/B00/SECRET_TOK", server.base_url());

    let mut env = BTreeMap::new();
    if let Some(obj) = fixture.get("env").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                env.insert(k.clone(), s.to_string());
            }
        }
    }
    env.insert("SLACK_URL".to_string(), webhook_url.clone());

    let ff = parse_fastfile(fixture["fastfile"].as_str().unwrap_or(""))?;
    let cfg = ExecutionConfig {
        dry_run: false,
        env,
        ..ExecutionConfig::default()
    };
    let trace = execute_fastfile(&ff, Some("ios"), "notify", &cfg)?;
    let recorded = server.finish();

    let trace_json = serde_json::to_string(&trace)?;
    let mut ok = trace.succeeded && recorded.len() == 1;

    let mut block_count = 0usize;
    if let Some(req) = recorded.first() {
        let body_json: serde_json::Value = serde_json::from_str(&req.body)?;
        block_count = body_json["blocks"].as_array().map(Vec::len).unwrap_or(0);
        if body_json["channel"].as_str() != fixture["expected_channel"].as_str()
            || body_json["username"].as_str() != fixture["expected_username"].as_str()
            || body_json["attachments"][0]["color"].as_str() != fixture["expected_color"].as_str()
            || block_count < 3
        {
            ok = false;
        }
        if let Some(forbids) = fixture.get("forbidden_secrets").and_then(|v| v.as_array()) {
            for f in forbids {
                if let Some(sec) = f.as_str() {
                    if req.body.contains(sec) || trace_json.contains(sec) {
                        ok = false;
                    }
                }
            }
        }
        if trace_json.contains(&webhook_url) {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "http_posts={} blocks={block_count} secrets_scrubbed={ok}",
            recorded.len()
        ),
    ))
}

fn eval_secret_redaction_audit(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut env = BTreeMap::new();
    if let Some(obj) = fixture.get("env").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                env.insert(k.clone(), s.to_string());
            }
        }
    }
    let ff = parse_fastfile(fixture["fastfile"].as_str().unwrap_or(""))?;
    let cfg = ExecutionConfig {
        dry_run: false,
        env,
        ..ExecutionConfig::default()
    };
    let trace = execute_fastfile(&ff, Some("ios"), "leaky_pipeline", &cfg)?;
    let trace_json = serde_json::to_string(&trace)?;

    let mut ok = !trace.succeeded && trace.error_handler_ran;
    let mut leaked = Vec::new();
    if let Some(forbids) = fixture
        .get("forbidden_substrings")
        .and_then(|v| v.as_array())
    {
        for f in forbids {
            if let Some(sec) = f.as_str() {
                if trace_json.contains(sec) {
                    ok = false;
                    leaked.push(sec.to_string());
                }
            }
        }
    }
    if let Some(markers) = fixture
        .get("expected_redaction_markers")
        .and_then(|v| v.as_array())
    {
        for m in markers {
            if let Some(ms) = m.as_str() {
                if !trace_json.contains(ms) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "error_handler={} leaked_count={} markers_present={ok}",
            trace.error_handler_ran,
            leaked.len()
        ),
    ))
}

fn eval_privacy_manifest(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mode = fixture
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("standalone");

    if mode == "archive" {
        let mut zw = ZipWriter::new();
        if let Some(entries) = fixture.get("entries").and_then(|v| v.as_array()) {
            for ent in entries {
                let path = ent["path"].as_str().unwrap_or("");
                if let Some(xml) = ent.get("xml").and_then(|v| v.as_str()) {
                    let as_bp = ent
                        .get("bplist00")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let raw = if as_bp {
                        encode_bplist(&parse_xml_plist_value(xml)?)?
                    } else {
                        xml.as_bytes().to_vec()
                    };
                    zw.add_deflated(path.to_string(), &raw);
                } else {
                    zw.add_stored(path.to_string(), b"stub");
                }
            }
        }
        let require_app = fixture
            .get("require_app_manifest")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let report =
            inspect_archive_privacy_manifests(&zw.finish(), ZipLimits::default(), require_app)?;
        let mut ok = true;
        if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
            if report.valid != exp_valid {
                ok = false;
            }
        }
        if let Some(exp_count) = fixture
            .get("expected_manifest_count")
            .and_then(|v| v.as_u64())
        {
            if report.manifests.len() != exp_count as usize {
                ok = false;
            }
        }
        if let Some(exp_app) = fixture
            .get("expected_app_manifest_present")
            .and_then(|v| v.as_bool())
        {
            if report.app_manifest_present != exp_app {
                ok = false;
            }
        }
        if let Some(exp_codes) = fixture
            .get("expected_issue_codes")
            .and_then(|v| v.as_array())
        {
            let got: Vec<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
            for c in exp_codes {
                if let Some(cs) = c.as_str() {
                    if !got.contains(&cs) {
                        ok = false;
                    }
                }
            }
        }
        return Ok((
            ok,
            format!(
                "manifests={} valid={} issues={}",
                report.manifests.len(),
                report.valid,
                report.issues.len()
            ),
        ));
    }

    // Standalone mode: test XML and optionally bplist00 roundtrip
    let xml = fixture["xml"].as_str().unwrap_or("");
    let rep_xml = validate_privacy_manifest_bytes(xml.as_bytes(), "PrivacyInfo.xcprivacy")?;
    let mut ok = true;
    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if rep_xml.valid != exp_valid {
            ok = false;
        }
    }
    if let Some(exp_apis) = fixture.get("expected_api_count").and_then(|v| v.as_u64()) {
        if rep_xml.manifest.accessed_api_types.len() != exp_apis as usize {
            ok = false;
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_issue_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = rep_xml.issues.iter().map(|i| i.code.as_str()).collect();
        for c in exp_codes {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }
    let test_bplist = fixture
        .get("also_test_bplist00")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if test_bplist {
        let bp_bytes = encode_bplist(&parse_xml_plist_value(xml)?)?;
        let rep_bp = validate_privacy_manifest_bytes(&bp_bytes, "PrivacyInfo.xcprivacy")?;
        if rep_bp.valid != rep_xml.valid
            || rep_bp.manifest.accessed_api_types != rep_xml.manifest.accessed_api_types
            || rep_bp.manifest.tracking != rep_xml.manifest.tracking
            || rep_bp.manifest.tracking_domains != rep_xml.manifest.tracking_domains
            || rep_bp.issues.len() != rep_xml.issues.len()
        {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "valid={} apis={} issues={} bplist00_checked={test_bplist}",
            rep_xml.valid,
            rep_xml.manifest.accessed_api_types.len(),
            rep_xml.issues.len()
        ),
    ))
}

fn eval_export_options(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut ok = true;
    let mut checked = 0usize;

    if let Some(cases) = fixture.get("cases").and_then(|v| v.as_array()) {
        for case in cases {
            checked += 1;
            let opts: ExportOptions = serde_json::from_value(case["options"].clone())?;
            let xml = generate_export_options_plist(&opts);
            let rep = parse_export_options_plist_bytes(xml.as_bytes())?;
            if let Some(exp_valid) = case.get("expected_valid").and_then(|v| v.as_bool()) {
                if rep.valid != exp_valid {
                    ok = false;
                }
            }
            if rep.options.method != opts.method
                || rep.options.team_id != opts.team_id
                || rep.options.signing_style != opts.signing_style
                || rep.options.provisioning_profiles != opts.provisioning_profiles
                || rep.options.strip_swift_symbols != opts.strip_swift_symbols
            {
                ok = false;
            }
            // Verify bplist00 parse parity too
            let bp = encode_bplist(&parse_xml_plist_value(&xml)?)?;
            let rep_bp = parse_export_options_plist_bytes(&bp)?;
            if rep_bp.options != rep.options || rep_bp.valid != rep.valid {
                ok = false;
            }
            if let Some(exp_codes) = case.get("expected_issue_codes").and_then(|v| v.as_array()) {
                let got: Vec<&str> = rep.issues.iter().map(|i| i.code.as_str()).collect();
                for c in exp_codes {
                    if let Some(cs) = c.as_str() {
                        if !got.contains(&cs) {
                            ok = false;
                        }
                    }
                }
            }
        }
    } else if let Some(xml) = fixture.get("xml").and_then(|v| v.as_str()) {
        checked = 1;
        let rep = parse_export_options_plist_bytes(xml.as_bytes())?;
        if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
            if rep.valid != exp_valid {
                ok = false;
            }
        }
        if let Some(exp_codes) = fixture
            .get("expected_issue_codes")
            .and_then(|v| v.as_array())
        {
            let got: Vec<&str> = rep.issues.iter().map(|i| i.code.as_str()).collect();
            for c in exp_codes {
                if let Some(cs) = c.as_str() {
                    if !got.contains(&cs) {
                        ok = false;
                    }
                }
            }
        }
    }

    Ok((ok, format!("export_options_cases={checked} ok={ok}")))
}

fn eval_apk_manifest_verify(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let use_sha1 = fixture
        .get("use_sha1")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let signer_name = fixture
        .get("signer_name")
        .and_then(|v| v.as_str())
        .unwrap_or("CERT");

    let mut signed_items: Vec<(String, Vec<u8>)> = Vec::new();
    if let Some(arr) = fixture.get("signed_entries").and_then(|v| v.as_array()) {
        for item in arr {
            let name = item["name"].as_str().unwrap_or("").to_string();
            let content = item["content"].as_str().unwrap_or("").as_bytes().to_vec();
            signed_items.push((name, content));
        }
    }
    let refs: Vec<(&str, &[u8])> = signed_items
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let (mut mf_bytes, sf_bytes) = build_jar_manifest_and_sf(&refs, use_sha1);

    if fixture
        .get("tamper_manifest_mf")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        if let Ok(text) = std::str::from_utf8(&mf_bytes) {
            mf_bytes = text
                .replace("Created-By: fastlane-rs", "Created-By: tampered-rs")
                .into_bytes();
        }
    }

    let tamper_entry = fixture.get("tamper_entry").and_then(|v| v.as_str());
    let drop_entry = fixture.get("drop_entry").and_then(|v| v.as_str());

    let mut zw = ZipWriter::new();
    for (name, content) in &signed_items {
        if drop_entry == Some(name.as_str()) {
            continue;
        }
        if tamper_entry == Some(name.as_str()) {
            let mut modified = content.clone();
            modified.extend_from_slice(b"TAMPERED");
            zw.add_deflated(name.clone(), &modified);
        } else {
            zw.add_deflated(name.clone(), content);
        }
    }
    if let Some(unsigned) = fixture.get("unsigned_entries").and_then(|v| v.as_array()) {
        for u in unsigned {
            let name = u["name"].as_str().unwrap_or("assets/injected.bin");
            let content = u["content"].as_str().unwrap_or("extra").as_bytes();
            zw.add_deflated(name.to_string(), content);
        }
    }
    zw.add_deflated("META-INF/MANIFEST.MF".to_string(), &mf_bytes);
    zw.add_deflated(format!("META-INF/{signer_name}.SF"), &sf_bytes);
    zw.add_stored(
        format!("META-INF/{signer_name}.RSA"),
        b"SYNTHETIC-PKCS7-CERT-BLOCK",
    );

    let archive = zw.finish();
    let report = verify_apk_manifest_bytes(&archive, ZipLimits::default())?;

    let mut ok = true;
    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
        }
    }
    if let Some(exp_verified) = fixture
        .get("expected_verified_entries")
        .and_then(|v| v.as_u64())
    {
        if report.verified_entries != exp_verified as usize {
            ok = false;
        }
    }
    if let Some(exp_tampered) = fixture.get("expected_tampered").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_tampered
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if report.tampered_entries != exp {
            ok = false;
        }
    }
    if let Some(exp_unsigned) = fixture.get("expected_unsigned").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_unsigned
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if report.unsigned_entries != exp {
            ok = false;
        }
    }
    if let Some(exp_missing) = fixture.get("expected_missing").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_missing
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if report.missing_entries != exp {
            ok = false;
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_issue_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
        for c in exp_codes {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "valid={} verified={} tampered={} unsigned={} missing={}",
            report.valid,
            report.verified_entries,
            report.tampered_entries.len(),
            report.unsigned_entries.len(),
            report.missing_entries.len()
        ),
    ))
}

fn eval_gradle_config(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mode = fixture
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("parse");
    let mut ok = true;
    let mut count = 0usize;

    if let Some(cases) = fixture.get("cases").and_then(|v| v.as_array()) {
        for case in cases {
            count += 1;
            let src = case["gradle"].as_str().unwrap_or("");
            if mode == "update" {
                let upd: GradleConfigUpdate = serde_json::from_value(case["update"].clone())?;
                let res = update_gradle_config(src, &upd)?;
                let reparsed = parse_gradle_config(&res.content)?;
                if let Some(ref exp_id) = upd.application_id {
                    if reparsed.application_id.as_deref() != Some(exp_id.as_str()) {
                        ok = false;
                    }
                }
                if let Some(exp_c) = upd.compile_sdk {
                    if reparsed.compile_sdk != Some(exp_c) {
                        ok = false;
                    }
                }
                if let Some(exp_m) = upd.min_sdk {
                    if reparsed.min_sdk != Some(exp_m) {
                        ok = false;
                    }
                }
                if let Some(exp_t) = upd.target_sdk {
                    if reparsed.target_sdk != Some(exp_t) {
                        ok = false;
                    }
                }
                if let Some(preserve) = case.get("must_preserve").and_then(|v| v.as_array()) {
                    for p in preserve {
                        if let Some(ps) = p.as_str() {
                            if !res.content.contains(ps) {
                                ok = false;
                            }
                        }
                    }
                }
            } else {
                let cfg = parse_gradle_config(src)?;
                if let Some(exp_id) = case.get("expected_app_id").and_then(|v| v.as_str()) {
                    if cfg.application_id.as_deref() != Some(exp_id) {
                        ok = false;
                    }
                }
                if let Some(exp_c) = case.get("expected_compile_sdk").and_then(|v| v.as_u64()) {
                    if cfg.compile_sdk != Some(exp_c as u32) {
                        ok = false;
                    }
                }
                if let Some(exp_m) = case.get("expected_min_sdk").and_then(|v| v.as_u64()) {
                    if cfg.min_sdk != Some(exp_m as u32) {
                        ok = false;
                    }
                }
                if let Some(exp_t) = case.get("expected_target_sdk").and_then(|v| v.as_u64()) {
                    if cfg.target_sdk != Some(exp_t as u32) {
                        ok = false;
                    }
                }
                if let Some(sc_name) = case.get("check_signing_config").and_then(|v| v.as_str()) {
                    let Some(sc) = cfg.signing_configs.get(sc_name) else {
                        ok = false;
                        continue;
                    };
                    if let Some(exp_lit) = case
                        .get("expected_store_password_literal")
                        .and_then(|v| v.as_bool())
                    {
                        if sc.store_password_is_literal != exp_lit {
                            ok = false;
                        }
                    }
                    if let Some(exp_alias) = case.get("expected_key_alias").and_then(|v| v.as_str())
                    {
                        if sc.key_alias.as_deref() != Some(exp_alias) {
                            ok = false;
                        }
                    }
                    if let Some(exp_sf) = case.get("expected_store_file").and_then(|v| v.as_str()) {
                        if sc.store_file.as_deref() != Some(exp_sf) {
                            ok = false;
                        }
                    }
                }
            }
        }
    }

    Ok((
        ok,
        format!("gradle_config mode={mode} cases={count} ok={ok}"),
    ))
}

fn eval_google_play_deobfuscation(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut faults = Vec::new();
    if let Some(arr) = fixture.get("transient_faults").and_then(|v| v.as_array()) {
        for f in arr {
            faults.push(TransientFault {
                method: f["method"].as_str().unwrap_or("POST").to_string(),
                path_contains: f["path_contains"].as_str().unwrap_or("").to_string(),
                status_code: f["status_code"].as_u64().unwrap_or(429) as u16,
                retry_after: f
                    .get("retry_after")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                remaining: f["remaining"].as_u64().unwrap_or(1) as usize,
            });
        }
    }

    let server = start_stateful_gplay_mock_with_config(GplayMockConfig {
        starting_version_code: fixture
            .get("starting_version_code")
            .and_then(|v| v.as_i64())
            .unwrap_or(500),
        transient_faults: faults,
        ..GplayMockConfig::default()
    })?;

    let client = GooglePlayClient::new(server.base_url(), "ya29.synthetic-test-token")
        .with_retry_policy(RetryPolicy {
            max_retries: 3,
            base_backoff_ms: 1,
            max_backoff_ms: 5,
            ..RetryPolicy::default()
        });

    let pkg = fixture["package_name"]
        .as_str()
        .unwrap_or("com.example.app");
    let track = fixture["track"].as_str().unwrap_or("production");
    let aab_bytes = fixture["aab_payload"]
        .as_str()
        .unwrap_or("SYNTHETIC-AAB-BYTES")
        .as_bytes()
        .to_vec();
    let proguard_mapping_bytes = fixture
        .get("proguard_mapping")
        .and_then(|v| v.as_str())
        .map(|s| s.as_bytes().to_vec());
    let native_symbols_bytes = fixture
        .get("native_symbols")
        .and_then(|v| v.as_str())
        .map(|s| s.as_bytes().to_vec());

    let res = client.run_binary_play_release_with_mapping(&PlayBinaryReleaseWithMappingParams {
        package_name: pkg.to_string(),
        track: track.to_string(),
        aab_bytes,
        release: PlayTrackRelease {
            name: fixture["release_name"]
                .as_str()
                .unwrap_or("5.0.0")
                .to_string(),
            status: "completed".to_string(),
            version_codes: Vec::new(),
            rollout_fraction: None,
            release_notes: BTreeMap::new(),
            in_app_update_priority: Some(3),
        },
        proguard_mapping_bytes,
        native_symbols_bytes,
    })?;

    let recorded = server.finish();
    let mut ok = res.committed;
    if let Some(exp_types) = fixture
        .get("expected_deobfuscation_types")
        .and_then(|v| v.as_array())
    {
        let exp: Vec<String> = exp_types
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if res.uploaded_deobfuscation_types != exp {
            ok = false;
        }
    }
    if let Some(min_retries) = fixture.get("expected_min_retries").and_then(|v| v.as_u64()) {
        if res.http_retries < min_retries as usize {
            ok = false;
        }
    }
    let has_deob_post = recorded
        .iter()
        .any(|r| r.method == "POST" && r.path.contains("/deobfuscationfiles/"));
    if !has_deob_post {
        ok = false;
    }

    Ok((
        ok,
        format!(
            "vc={} deob_types={:?} retries={} calls={}",
            res.uploaded_version_code,
            res.uploaded_deobfuscation_types,
            res.http_retries,
            recorded.len()
        ),
    ))
}

fn eval_config_ecosystem(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mode = fixture
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("parse_all");
    let mut ok = true;

    if mode == "parse_all" {
        let scan = parse_scanfile(fixture["scanfile"].as_str().unwrap_or(""))?;
        let supply = parse_supplyfile(fixture["supplyfile"].as_str().unwrap_or(""))?;
        let snap = parse_snapfile(fixture["snapfile"].as_str().unwrap_or(""))?;
        let plugin = parse_pluginfile(fixture["pluginfile"].as_str().unwrap_or(""))?;

        if let Some(exp_scheme) = fixture.get("expected_scan_scheme").and_then(|v| v.as_str()) {
            if scan.scheme.as_deref() != Some(exp_scheme) {
                ok = false;
            }
        }
        if let Some(exp_track) = fixture
            .get("expected_supply_track")
            .and_then(|v| v.as_str())
        {
            if supply.track.as_deref() != Some(exp_track) {
                ok = false;
            }
        }
        if let Some(exp_devs) = fixture
            .get("expected_snap_device_count")
            .and_then(|v| v.as_u64())
        {
            if snap.devices.len() != exp_devs as usize {
                ok = false;
            }
        }
        if let Some(exp_plugins) = fixture
            .get("expected_plugin_count")
            .and_then(|v| v.as_u64())
        {
            if plugin.plugins.len() != exp_plugins as usize {
                ok = false;
            }
        }
        return Ok((
            ok,
            format!(
                "scan_scheme={:?} supply_track={:?} snap_devices={} plugins={}",
                scan.scheme,
                supply.track,
                snap.devices.len(),
                plugin.plugins.len()
            ),
        ));
    }

    // Precedence mode: CLI/lane kwargs > tool *file > Appfile
    let ff = parse_fastfile(fixture["fastfile"].as_str().unwrap_or(""))?;
    let mut cfg = ExecutionConfig {
        dry_run: true,
        ..ExecutionConfig::default()
    };
    if let Some(s) = fixture.get("appfile").and_then(|v| v.as_str()) {
        cfg.appfile = Some(parse_appfile(s)?);
    }
    if let Some(s) = fixture.get("gymfile").and_then(|v| v.as_str()) {
        cfg.gymfile = Some(parse_gymfile(s)?);
    }
    if let Some(s) = fixture.get("scanfile").and_then(|v| v.as_str()) {
        cfg.scanfile = Some(parse_scanfile(s)?);
    }
    if let Some(s) = fixture.get("deliverfile").and_then(|v| v.as_str()) {
        cfg.deliverfile = Some(parse_deliverfile(s)?);
    }
    if let Some(s) = fixture.get("supplyfile").and_then(|v| v.as_str()) {
        cfg.supplyfile = Some(parse_supplyfile(s)?);
    }
    if let Some(s) = fixture.get("snapfile").and_then(|v| v.as_str()) {
        cfg.snapfile = Some(parse_snapfile(s)?);
    }
    if let Some(s) = fixture.get("pluginfile").and_then(|v| v.as_str()) {
        cfg.pluginfile = Some(parse_pluginfile(s)?);
    }
    if let Some(opts_obj) = fixture.get("options").and_then(|v| v.as_object()) {
        for (k, v) in opts_obj {
            cfg.options.insert(k.clone(), json_to_value(v));
        }
    }

    let plat = fixture.get("platform").and_then(|v| v.as_str());
    let lane = fixture["lane"].as_str().unwrap_or("release");
    let trace = execute_fastfile(&ff, plat, lane, &cfg)?;
    if !trace.succeeded {
        ok = false;
    }
    if let Some(exp_steps) = fixture
        .get("expected_step_kwargs")
        .and_then(|v| v.as_array())
    {
        for check in exp_steps {
            let action = check["canonical_action"].as_str().unwrap_or("");
            let Some(step) = trace.steps.iter().find(|s| s.canonical_action == action) else {
                ok = false;
                continue;
            };
            if let Some(kv) = check.get("kwargs").and_then(|v| v.as_object()) {
                for (k, exp_v) in kv {
                    let expected_val = json_to_value(exp_v);
                    if step.kwargs.get(k) != Some(&expected_val) {
                        ok = false;
                    }
                }
            }
        }
    }

    Ok((
        ok,
        format!("steps={} precedence_ok={ok}", trace.steps.len()),
    ))
}

fn eval_ci_annotations(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut redactor = SecretRedactor::new();
    if let Some(secrets) = fixture.get("secrets").and_then(|v| v.as_array()) {
        for s in secrets {
            if let Some(ss) = s.as_str() {
                redactor.register_secret(ss);
            }
        }
    }

    let mut anns = Vec::new();
    if let Some(arr) = fixture.get("annotations").and_then(|v| v.as_array()) {
        for a in arr {
            let sev = match a["severity"].as_str().unwrap_or("error") {
                "warning" => AnnotationSeverity::Warning,
                "notice" => AnnotationSeverity::Notice,
                _ => AnnotationSeverity::Error,
            };
            anns.push(CiAnnotation {
                severity: sev,
                file: a.get("file").and_then(|v| v.as_str()).map(String::from),
                line: a.get("line").and_then(|v| v.as_u64()).map(|n| n as usize),
                col: a.get("col").and_then(|v| v.as_u64()).map(|n| n as usize),
                title: a.get("title").and_then(|v| v.as_str()).map(String::from),
                code: a.get("code").and_then(|v| v.as_str()).map(String::from),
                message: a["message"].as_str().unwrap_or("").to_string(),
            });
        }
    }

    let gha = format_ci_annotations(&anns, CiProvider::GitHubActions, Some(&redactor));
    let gl_txt = format_ci_annotations(&anns, CiProvider::GitLabCi, Some(&redactor));
    let gl_json = format_gitlab_code_quality_json(&anns, Some(&redactor));
    let gl_json_str = serde_json::to_string(&gl_json)?;
    let bitrise = format_ci_annotations(&anns, CiProvider::Bitrise, Some(&redactor));
    let circle = format_ci_annotations(&anns, CiProvider::CircleCi, Some(&redactor));

    let mut ok = gha.contains("::error ")
        && gha.contains("::warning ")
        && gl_txt.contains("[gitlab-ci:ERROR]")
        && bitrise.contains("[BITRISE ERROR]")
        && circle.contains("[CircleCI ERROR]")
        && gl_json.as_array().is_some_and(|a| a.len() == anns.len());

    // Verify provider auto-detection
    let mut gha_env = BTreeMap::new();
    gha_env.insert("GITHUB_ACTIONS".to_string(), "true".to_string());
    let mut gl_env = BTreeMap::new();
    gl_env.insert("GITLAB_CI".to_string(), "true".to_string());
    let mut br_env = BTreeMap::new();
    br_env.insert("BITRISE_IO".to_string(), "true".to_string());
    let mut cc_env = BTreeMap::new();
    cc_env.insert("CIRCLECI".to_string(), "true".to_string());
    if detect_ci_provider(&gha_env) != CiProvider::GitHubActions
        || detect_ci_provider(&gl_env) != CiProvider::GitLabCi
        || detect_ci_provider(&br_env) != CiProvider::Bitrise
        || detect_ci_provider(&cc_env) != CiProvider::CircleCi
    {
        ok = false;
    }

    // Verify zero secret leakage across all rendered formats
    let combined = format!("{gha}\n{gl_txt}\n{gl_json_str}\n{bitrise}\n{circle}");
    if !redactor.find_leaked_secrets(&combined).is_empty() {
        ok = false;
    }
    if let Some(must_contain) = fixture
        .get("expected_gha_substrings")
        .and_then(|v| v.as_array())
    {
        for sub in must_contain {
            if let Some(s) = sub.as_str() {
                if !gha.contains(s) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "providers=4 annotations={} leaked={}",
            anns.len(),
            redactor.find_leaked_secrets(&combined).len()
        ),
    ))
}

fn eval_doctor_preflight(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("fastlane_rs_doctor_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;

    let write_rel = |rel: &str, bytes: &[u8]| -> Result<(), Box<dyn std::error::Error>> {
        let p = tmp_dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, bytes)?;
        Ok(())
    };

    if let Some(files) = fixture.get("text_files").and_then(|v| v.as_object()) {
        for (rel, content) in files {
            if let Some(s) = content.as_str() {
                write_rel(rel, s.as_bytes())?;
            }
        }
    }

    // Optional PNG screenshots
    if let Some(pngs) = fixture.get("png_files").and_then(|v| v.as_array()) {
        for p in pngs {
            let rel = p["path"]
                .as_str()
                .unwrap_or("fastlane/screenshots/en-US/s.png");
            let w = p["width"].as_u64().unwrap_or(1290) as u32;
            let h = p["height"].as_u64().unwrap_or(2796) as u32;
            let color_type = p["color_type"].as_u64().unwrap_or(2) as u8;
            let bytes = build_minimal_png(w, h, color_type, false);
            write_rel(rel, &bytes)?;
        }
    }

    // Optional synthetic X.509 cert + .mobileprovision
    let mut cert_path = None;
    let mut profile_path = None;
    if let Some(sign) = fixture.get("signing").and_then(|v| v.as_object()) {
        let to_asn1 = |iso: &str| -> String { iso.replace(['-', ':', 'T'], "") };
        let spec = TestX509Spec {
            serial_bytes: vec![0x01, 0x23, 0x45],
            issuer_cn: "Apple Worldwide Developer Relations".to_string(),
            issuer_o: "Apple Inc.".to_string(),
            subject_cn: sign
                .get("subject_cn")
                .and_then(|v| v.as_str())
                .unwrap_or("Apple Distribution: Example Corp (TEAM123456)")
                .to_string(),
            subject_ou: sign
                .get("team_id")
                .and_then(|v| v.as_str())
                .unwrap_or("TEAM123456")
                .to_string(),
            subject_o: "Example Corp".to_string(),
            subject_c: "US".to_string(),
            not_before_asn1: to_asn1(
                sign.get("not_before")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-01-01T00:00:00Z"),
            ),
            not_after_asn1: to_asn1(
                sign.get("not_after")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2027-01-01T00:00:00Z"),
            ),
        };
        let cert_der = build_x509_cert_der(&spec);
        let cert_b64 = base64_encode(&cert_der);
        write_rel("certs/dist.cer", &cert_der)?;
        cert_path = Some(tmp_dir.join("certs/dist.cer"));

        let team_id = sign
            .get("profile_team_id")
            .and_then(|v| v.as_str())
            .unwrap_or("TEAM123456");
        let bundle_id = sign
            .get("profile_bundle_id")
            .and_then(|v| v.as_str())
            .unwrap_or("com.example.app");
        let prof_exp = sign
            .get("profile_expiration")
            .and_then(|v| v.as_str())
            .unwrap_or("2027-01-01T00:00:00Z");
        let prof_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>AppIDName</key><string>ExampleApp</string>
<key>CreationDate</key><date>2024-01-01T00:00:00Z</date>
<key>DeveloperCertificates</key><array><data>{cert_b64}</data></array>
<key>Entitlements</key><dict>
  <key>application-identifier</key><string>{team_id}.{bundle_id}</string>
  <key>com.apple.developer.team-identifier</key><string>{team_id}</string>
  <key>get-task-allow</key><false/>
  <key>aps-environment</key><string>production</string>
  <key>beta-reports-active</key><true/>
</dict>
<key>ExpirationDate</key><date>{prof_exp}</date>
<key>Name</key><string>AppStore Example</string>
<key>TeamIdentifier</key><array><string>{team_id}</string></array>
<key>UUID</key><string>11111111-2222-3333-4444-555555555555</string>
</dict></plist>"#
        );
        let cms = wrap_plist_in_cms_envelope(&prof_xml);
        write_rel("certs/AppStore.mobileprovision", &cms)?;
        profile_path = Some(tmp_dir.join("certs/AppStore.mobileprovision"));
    }

    // Optional signed or tampered APK (with optional compiled binary AXML debuggable manifest)
    let mut apk_path = None;
    if let Some(apk_cfg) = fixture.get("apk").and_then(|v| v.as_object()) {
        let dex_bytes = b"dex\n039\0SYNTHETIC-DEX-BODY";
        let res_bytes = b"RES-TABLE";
        let axml_debuggable = apk_cfg.get("axml_debuggable").and_then(|v| v.as_bool());
        let axml_bytes = axml_debuggable.map(|dbg| {
            encode_axml_manifest(
                &AxmlManifestSpec {
                    package_name: Some("com.example.doctor".to_string()),
                    version_code: Some(42),
                    version_name: Some("1.4.2".to_string()),
                    min_sdk_version: Some(24),
                    target_sdk_version: Some(35),
                    permissions: vec!["android.permission.INTERNET".to_string()],
                    debuggable: Some(dbg),
                    ..AxmlManifestSpec::default()
                },
                AxmlStringPoolEncoding::Utf8,
            )
        });
        let mut signed_entries: Vec<(&str, &[u8])> =
            vec![("classes.dex", dex_bytes), ("resources.arsc", res_bytes)];
        if let Some(ref ax) = axml_bytes {
            signed_entries.push(("AndroidManifest.xml", ax.as_slice()));
        }
        let (mf, sf) = build_jar_manifest_and_sf(&signed_entries, false);
        let tamper_dex = apk_cfg
            .get("tamper_dex")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mut zw = ZipWriter::new();
        if tamper_dex {
            zw.add_deflated("classes.dex".to_string(), b"dex\n039\0MODIFIED-DEX");
        } else {
            zw.add_deflated("classes.dex".to_string(), dex_bytes);
        }
        zw.add_deflated("resources.arsc".to_string(), res_bytes);
        if let Some(ref ax) = axml_bytes {
            zw.add_deflated("AndroidManifest.xml".to_string(), ax);
        }
        zw.add_deflated("META-INF/MANIFEST.MF".to_string(), &mf);
        zw.add_deflated("META-INF/CERT.SF".to_string(), &sf);
        zw.add_stored("META-INF/CERT.RSA".to_string(), b"CERT-BLOCK");
        write_rel("build/app-release.apk", &zw.finish())?;
        apk_path = Some(tmp_dir.join("build/app-release.apk"));
    } else if let Some(aab_cfg) = fixture.get("aab_proto").and_then(|v| v.as_object()) {
        let aab_bytes = build_synthetic_aab_proto_from_json(aab_cfg);
        write_rel("build/app-release.aab", &aab_bytes)?;
        apk_path = Some(tmp_dir.join("build/app-release.aab"));
    } else if let Some(ipa_cfg) = fixture.get("ipa").and_then(|v| v.as_object()) {
        let ipa_bytes = build_synthetic_ipa_from_json(ipa_cfg)?;
        write_rel("build/App.ipa", &ipa_bytes)?;
        apk_path = Some(tmp_dir.join("build/App.ipa"));
    }

    // Optional separate IPA + dSYM pair for combined doctor runs
    let mut doctor_ipa_path = None;
    let mut doctor_dsym_path = None;
    if let Some(dsym_cfg) = fixture.get("ipa_and_dsym").and_then(|v| v.as_object()) {
        let (ipa_bytes, dsym_bytes) = build_synthetic_ipa_and_dsym_from_json(dsym_cfg)?;
        write_rel("build/AppCombined.ipa", &ipa_bytes)?;
        write_rel("build/AppCombined.app.dSYM.zip", &dsym_bytes)?;
        doctor_ipa_path = Some(tmp_dir.join("build/AppCombined.ipa"));
        doctor_dsym_path = Some(tmp_dir.join("build/AppCombined.app.dSYM.zip"));
    }

    // Optional AppIcon.appiconset synthetic PNGs
    let mut app_icon_path = None;
    if let Some(ai_cfg) = fixture.get("app_icon").and_then(|v| v.as_object()) {
        if let Some(contents) = ai_cfg.get("contents_json").and_then(|v| v.as_str()) {
            write_rel(
                "ios/App/Assets.xcassets/AppIcon.appiconset/Contents.json",
                contents.as_bytes(),
            )?;
            if let Some(pngs) = ai_cfg.get("pngs").and_then(|v| v.as_array()) {
                for p in pngs {
                    let fname = p["filename"].as_str().unwrap_or("icon.png");
                    let w = p["width"].as_u64().unwrap_or(1024) as u32;
                    let h = p["height"].as_u64().unwrap_or(1024) as u32;
                    let color_type = p["color_type"].as_u64().unwrap_or(2) as u8;
                    let with_trns = p["with_trns"].as_bool().unwrap_or(false);
                    let bytes = build_minimal_png(w, h, color_type, with_trns);
                    write_rel(
                        &format!("ios/App/Assets.xcassets/AppIcon.appiconset/{fname}"),
                        &bytes,
                    )?;
                }
            }
            app_icon_path = Some(tmp_dir.join("ios/App/Assets.xcassets/AppIcon.appiconset"));
        }
    }

    // Optional .entitlements file
    let mut entitlements_path = None;
    if let Some(ent_xml) = fixture.get("entitlements_xml").and_then(|v| v.as_str()) {
        write_rel("ios/App/App.entitlements", ent_xml.as_bytes())?;
        entitlements_path = Some(tmp_dir.join("ios/App/App.entitlements"));
    }

    let mut redactor = SecretRedactor::new();
    if let Some(secs) = fixture.get("secrets").and_then(|v| v.as_array()) {
        for s in secs {
            if let Some(ss) = s.as_str() {
                redactor.register_secret(ss);
            }
        }
    }

    let now_unix = fixture
        .get("now_unix")
        .and_then(|v| v.as_i64())
        .unwrap_or(1_767_225_600); // 2026-01-01T00:00:00Z
    let opts = DoctorOptions {
        project_dir: tmp_dir.clone(),
        now_unix,
        cert: cert_path,
        profile: profile_path,
        entitlements: entitlements_path,
        app_icon: app_icon_path,
        apk_or_aab: apk_path,
        ipa: doctor_ipa_path,
        dsym_zip: doctor_dsym_path,
        bundle_id: fixture
            .get("bundle_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        team_id: fixture
            .get("team_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        ..DoctorOptions::default()
    };

    let report = run_doctor(&opts, Some(&redactor));
    let report_json = serde_json::to_string(&report)?;
    let gha_anns = format_doctor_annotations(&report, CiProvider::GitHubActions, Some(&redactor));
    let gl_json = format_doctor_gitlab_code_quality(&report, Some(&redactor));
    let gl_str = serde_json::to_string(&gl_json)?;

    let _ = fs::remove_dir_all(&tmp_dir);

    let mut ok = true;
    if let Some(exp_ok) = fixture.get("expected_ok").and_then(|v| v.as_bool()) {
        if report.ok != exp_ok {
            ok = false;
        }
    }
    if let Some(min_run) = fixture
        .get("expected_min_checks_run")
        .and_then(|v| v.as_u64())
    {
        if report.summary.checks_run < min_run as usize {
            ok = false;
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_diagnostic_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = report.diagnostics.iter().map(|d| d.code.as_str()).collect();
        for c in exp_codes {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }
    if let Some(forbids) = fixture
        .get("forbidden_substrings")
        .and_then(|v| v.as_array())
    {
        let all_outputs = format!("{report_json}\n{gha_anns}\n{gl_str}");
        for f in forbids {
            if let Some(fs_str) = f.as_str() {
                if all_outputs.contains(fs_str) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "ok={} run={} errors={} warnings={}",
            report.ok,
            report.summary.checks_run,
            report.summary.error_count,
            report.summary.warning_count
        ),
    ))
}

fn eval_coverage_gate(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let inputs = fixture["inputs"]
        .as_array()
        .ok_or("coverage_gate fixture missing inputs array")?;
    let mut parsed = Vec::new();
    for item in inputs {
        let content = item["content"].as_str().unwrap_or("");
        let rep = match item.get("format").and_then(|v| v.as_str()) {
            Some("lcov") => parse_coverage_with_format(CoverageFormat::Lcov, content)?,
            Some("cobertura") => parse_coverage_with_format(CoverageFormat::Cobertura, content)?,
            Some("jacoco") => parse_coverage_with_format(CoverageFormat::Jacoco, content)?,
            _ => parse_coverage_auto(content)?,
        };
        parsed.push(rep);
    }
    let merged = merge_coverage_reports(&parsed);
    let opts: CoverageGateOptions = fixture
        .get("options")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?
        .unwrap_or_default();
    let gate = evaluate_coverage_gate(&merged, &opts);
    let md = format_coverage_markdown(&gate);
    let gha = format_coverage_annotations(&gate, CiProvider::GitHubActions, None);
    let gl = format_coverage_gitlab_code_quality(&gate, None);

    let mut ok = true;
    if let Some(exp_passed) = fixture.get("expected_passed").and_then(|v| v.as_bool()) {
        if gate.passed != exp_passed {
            ok = false;
        }
    }
    if let Some(exp_line_rate) = fixture
        .get("expected_line_rate_pct_x100")
        .and_then(|v| v.as_u64())
    {
        if gate.report.line_rate_pct_x100 != exp_line_rate {
            ok = false;
        }
    }
    if let Some(exp_branch_rate) = fixture
        .get("expected_branch_rate_pct_x100")
        .and_then(|v| v.as_u64())
    {
        if gate.report.branch_rate_pct_x100 != exp_branch_rate {
            ok = false;
        }
    }
    if let Some(exp_fn_rate) = fixture
        .get("expected_function_rate_pct_x100")
        .and_then(|v| v.as_u64())
    {
        if gate.report.function_rate_pct_x100 != exp_fn_rate {
            ok = false;
        }
    }
    if let Some(exp_files) = fixture.get("expected_file_count").and_then(|v| v.as_u64()) {
        if gate.report.files.len() != exp_files as usize {
            ok = false;
        }
    }
    if let Some(exp_ignored) = fixture
        .get("expected_ignored_count")
        .and_then(|v| v.as_u64())
    {
        if gate.report.ignored_files.len() != exp_ignored as usize {
            ok = false;
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_violation_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = gate.violations.iter().map(|v| v.code.as_str()).collect();
        for c in exp_codes {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }
    if let Some(exp_md_subs) = fixture
        .get("expected_markdown_substrings")
        .and_then(|v| v.as_array())
    {
        for s in exp_md_subs {
            if let Some(sub) = s.as_str() {
                if !md.contains(sub) {
                    ok = false;
                }
            }
        }
    }
    if let Some(exp_gha_subs) = fixture
        .get("expected_gha_substrings")
        .and_then(|v| v.as_array())
    {
        for s in exp_gha_subs {
            if let Some(sub) = s.as_str() {
                if !gha.contains(sub) {
                    ok = false;
                }
            }
        }
    }
    if let Some(exp_gl_min) = fixture
        .get("expected_gitlab_issues")
        .and_then(|v| v.as_u64())
    {
        let got_len = gl.as_array().map(|a| a.len()).unwrap_or(0);
        if got_len != exp_gl_min as usize {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "passed={} line={} branch={} fn={} files={} violations={}",
            gate.passed,
            gate.report.line_rate_pct_x100,
            gate.report.branch_rate_pct_x100,
            gate.report.function_rate_pct_x100,
            gate.report.files.len(),
            gate.violations.len()
        ),
    ))
}

fn eval_appicon_validate(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let contents_json = fixture["contents_json"].as_str().unwrap_or("{}");
    let mut files = BTreeMap::new();
    if let Some(pngs) = fixture.get("files").and_then(|v| v.as_array()) {
        for f in pngs {
            let fname = f["filename"].as_str().unwrap_or("icon.png").to_string();
            let fmt = f.get("format").and_then(|v| v.as_str()).unwrap_or("png");
            let w = f["width"].as_u64().unwrap_or(1024) as u32;
            let h = f["height"].as_u64().unwrap_or(1024) as u32;
            let bytes = match fmt {
                "jpeg" => build_minimal_jpeg(w as u16, h as u16, false),
                "corrupt" => b"not-a-png".to_vec(),
                _ => {
                    let ct = f.get("color_type").and_then(|v| v.as_u64()).unwrap_or(2) as u8;
                    let trns = f
                        .get("with_trns")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    build_minimal_png(w, h, ct, trns)
                }
            };
            files.insert(fname, bytes);
        }
    }

    let report = validate_appiconset_map(contents_json, &files)?;
    let mut ok = true;
    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
        }
    }
    if let Some(exp_mkt) = fixture
        .get("expected_has_marketing_1024")
        .and_then(|v| v.as_bool())
    {
        if report.has_marketing_1024 != exp_mkt {
            ok = false;
        }
    }
    if let Some(exp_alpha) = fixture
        .get("expected_marketing_alpha")
        .and_then(|v| v.as_bool())
    {
        if report.marketing_1024_has_alpha != exp_alpha {
            ok = false;
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_codes {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }
    if let Some(exp_itms) = fixture
        .get("expected_itms_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = report
            .errors
            .iter()
            .filter_map(|e| e.itms_code.as_deref())
            .collect();
        for c in exp_itms {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }
    if let Some(exp_warn) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        for c in exp_warn {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "valid={} slots={} mkt1024={} errors={} warnings={}",
            report.valid,
            report.slots_checked,
            report.has_marketing_1024,
            report.errors.len(),
            report.warnings.len()
        ),
    ))
}

fn eval_entitlements_validate(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let prof_xml = fixture["profile_plist_xml"].as_str().unwrap_or("");
    let cms = wrap_plist_in_cms_envelope(prof_xml);
    let profile = parse_mobileprovision(&cms)?;

    let ent_xml = fixture["entitlements_plist_xml"].as_str().unwrap_or("");
    let use_bplist = fixture
        .get("also_test_bplist")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let opts = EntitlementsVerifyOptions {
        expected_bundle_id: fixture
            .get("expected_bundle_id")
            .and_then(|v| v.as_str())
            .map(String::from),
    };

    let report = validate_entitlements_against_profile(ent_xml.as_bytes(), &profile, &opts)?;
    let mut ok = true;

    if use_bplist {
        let pv = parse_xml_plist_value(ent_xml)?;
        let bp = encode_bplist(&pv)?;
        let bp_report = validate_entitlements_against_profile(&bp, &profile, &opts)?;
        if bp_report != report {
            ok = false;
        }
    }

    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_codes {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }
    if let Some(exp_itms) = fixture
        .get("expected_itms_codes")
        .and_then(|v| v.as_array())
    {
        let got: Vec<&str> = report
            .errors
            .iter()
            .filter_map(|e| e.itms_code.as_deref())
            .collect();
        for c in exp_itms {
            if let Some(cs) = c.as_str() {
                if !got.contains(&cs) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "valid={} keys={} errors={} warnings={}",
            report.valid,
            report.checked_keys.len(),
            report.errors.len(),
            report.warnings.len()
        ),
    ))
}

fn eval_google_play_rollout_lifecycle(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut seeded_tracks = BTreeMap::new();
    if let Some(obj) = fixture.get("seeded_tracks").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            seeded_tracks.insert(k.clone(), v.clone());
        }
    }
    let transient_faults: Vec<TransientFault> = fixture
        .get("transient_faults")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let server = start_stateful_gplay_mock_with_config(GplayMockConfig {
        expected_rsa_public_key_pem: None,
        starting_version_code: 900,
        seeded_tracks,
        seeded_inapp_products: BTreeMap::new(),
        transient_faults,
    })?;
    let client = GooglePlayClient::new(server.base_url(), "ya29.rollout-mock").with_retry_policy(
        RetryPolicy {
            max_retries: 4,
            base_backoff_ms: 1,
            max_backoff_ms: 10,
            honor_retry_after: true,
            retry_statuses: vec![429, 503],
        },
    );

    let pkg = fixture["package_name"]
        .as_str()
        .unwrap_or("com.example.android")
        .to_string();
    let track = fixture["track"]
        .as_str()
        .unwrap_or("production")
        .to_string();

    let steps = fixture["steps"]
        .as_array()
        .ok_or("google_play_rollout_lifecycle missing steps")?;

    let mut ok = true;
    let mut statuses = Vec::new();
    let mut total_conflicts = 0usize;
    let mut total_http_retries = 0usize;

    for step in steps {
        let action_str = step["action"].as_str().unwrap_or("");
        let action = match action_str {
            "halt" => PlayRolloutAction::Halt,
            "resume" => PlayRolloutAction::Resume,
            "complete" => PlayRolloutAction::Complete,
            other => return Err(format!("unknown rollout action '{other}'").into()),
        };
        let params = PlayRolloutControlParams {
            package_name: pkg.clone(),
            track: step
                .get("track")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| track.clone()),
            release_name: step
                .get("release_name")
                .and_then(|v| v.as_str())
                .map(String::from),
            resume_user_fraction: step
                .get("resume_user_fraction")
                .and_then(|v| v.as_str())
                .map(String::from),
            release_notes: BTreeMap::new(),
        };

        let expect_error = step
            .get("expect_error")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let res = client.control_rollout(action, &params);
        if expect_error {
            if res.is_ok() {
                ok = false;
            }
            statuses.push(format!("{action_str}:rejected"));
        } else {
            let r = res?;
            total_conflicts += r.conflict_retries;
            total_http_retries += r.http_retries;
            if let Some(exp_st) = step.get("expected_status").and_then(|v| v.as_str()) {
                if r.final_status != exp_st {
                    ok = false;
                }
            }
            if let Some(exp_frac) = step.get("expected_fraction") {
                if exp_frac.is_null() {
                    if r.user_fraction.is_some() {
                        ok = false;
                    }
                } else if r.user_fraction.as_deref() != exp_frac.as_str() {
                    ok = false;
                }
            }
            statuses.push(format!("{action_str}->{}", r.final_status));
        }
    }

    if let Some(min_conf) = fixture
        .get("expected_min_conflict_retries")
        .and_then(|v| v.as_u64())
    {
        if total_conflicts < min_conf as usize {
            ok = false;
        }
    }
    if let Some(min_http) = fixture
        .get("expected_min_http_retries")
        .and_then(|v| v.as_u64())
    {
        if total_http_retries < min_http as usize {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "steps=[{}] conflicts={} http_retries={}",
            statuses.join(","),
            total_conflicts,
            total_http_retries
        ),
    ))
}

fn eval_google_play_inapp_products(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let products: Vec<PlayInAppProduct> = serde_json::from_value(fixture["products"].clone())?;
    let mode = fixture
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("sync");

    if mode == "validate_only" {
        let report = validate_play_inapp_products(&products);
        let mut ok = true;
        if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
            if report.valid != exp_valid {
                ok = false;
            }
        }
        if let Some(exp_codes) = fixture
            .get("expected_error_codes")
            .and_then(|v| v.as_array())
        {
            let got: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
            for c in exp_codes {
                if let Some(cs) = c.as_str() {
                    if !got.contains(&cs) {
                        ok = false;
                    }
                }
            }
        }
        return Ok((
            ok,
            format!(
                "valid={} products={} errors={} warnings={}",
                report.valid,
                report.product_count,
                report.errors.len(),
                report.warnings.len()
            ),
        ));
    }

    let mut seeded_inapp_products = BTreeMap::new();
    if let Some(obj) = fixture
        .get("seeded_inapp_products")
        .and_then(|v| v.as_object())
    {
        for (k, v) in obj {
            seeded_inapp_products.insert(k.clone(), v.clone());
        }
    }
    let transient_faults: Vec<TransientFault> = fixture
        .get("transient_faults")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let server = start_stateful_gplay_mock_with_config(GplayMockConfig {
        expected_rsa_public_key_pem: None,
        starting_version_code: 100,
        seeded_tracks: BTreeMap::new(),
        seeded_inapp_products,
        transient_faults,
    })?;
    let client =
        GooglePlayClient::new(server.base_url(), "ya29.iap-mock").with_retry_policy(RetryPolicy {
            max_retries: 4,
            base_backoff_ms: 1,
            max_backoff_ms: 10,
            honor_retry_after: true,
            retry_statuses: vec![429, 503],
        });
    let pkg = fixture["package_name"]
        .as_str()
        .unwrap_or("com.example.android");

    let res = client.sync_inapp_products(pkg, &products)?;
    let mut ok = true;

    let check_vec = |field: &str, actual: &[String]| -> bool {
        if let Some(arr) = fixture.get(field).and_then(|v| v.as_array()) {
            let exp: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            actual == exp.as_slice()
        } else {
            true
        }
    };
    if !check_vec("expected_created", &res.created_skus)
        || !check_vec("expected_updated", &res.updated_skus)
        || !check_vec("expected_unchanged", &res.unchanged_skus)
    {
        ok = false;
    }
    if let Some(min_retries) = fixture.get("expected_min_retries").and_then(|v| v.as_u64()) {
        if res.http_retries < min_retries as usize {
            ok = false;
        }
    }

    // Verify second sync is 100% idempotent (0 created, 0 updated)
    let res2 = client.sync_inapp_products(pkg, &products)?;
    if !res2.created_skus.is_empty() || !res2.updated_skus.is_empty() {
        ok = false;
    }

    Ok((
        ok,
        format!(
            "created={:?} updated={:?} unchanged={:?} retries={}",
            res.created_skus, res.updated_skus, res.unchanged_skus, res.http_retries
        ),
    ))
}

fn eval_fastfile_migrate(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let src = fixture["fastfile"].as_str().unwrap_or("");
    let report = analyze_fastfile_migration(src)?;
    let rendered = format_migration_report(&report);

    let mut ok = !rendered.is_empty();
    if let Some(exp_clean) = fixture
        .get("expected_parsed_cleanly")
        .and_then(|v| v.as_bool())
    {
        if report.parsed_cleanly != exp_clean {
            ok = false;
        }
    }
    if let Some(exp_lanes) = fixture.get("expected_total_lanes").and_then(|v| v.as_u64()) {
        if report.total_lanes != exp_lanes as usize {
            ok = false;
        }
    }
    if let Some(exp_native) = fixture
        .get("expected_native_actions")
        .and_then(|v| v.as_u64())
    {
        if report.native_actions != exp_native as usize {
            ok = false;
        }
    }
    if let Some(exp_sh) = fixture
        .get("expected_custom_sh_actions")
        .and_then(|v| v.as_u64())
    {
        if report.custom_sh_actions != exp_sh as usize {
            ok = false;
        }
    }
    if let Some(exp_unsup) = fixture
        .get("expected_unsupported_actions")
        .and_then(|v| v.as_u64())
    {
        if report.unsupported_actions != exp_unsup as usize {
            ok = false;
        }
    }
    if let Some(min_compat) = fixture
        .get("expected_min_compat_pct_x100")
        .and_then(|v| v.as_u64())
    {
        if report.compatibility_pct_x100 < min_compat {
            ok = false;
        }
    }
    if let Some(max_compat) = fixture
        .get("expected_max_compat_pct_x100")
        .and_then(|v| v.as_u64())
    {
        if report.compatibility_pct_x100 > max_compat {
            ok = false;
        }
    }
    if let Some(exp_constructs) = fixture
        .get("expected_ruby_constructs")
        .and_then(|v| v.as_array())
    {
        for c in exp_constructs {
            if let Some(cs) = c.as_str() {
                if !report.detected_ruby_constructs.iter().any(|x| x == cs) {
                    ok = false;
                }
            }
        }
    }
    if let Some(exp_env) = fixture.get("expected_env_vars").and_then(|v| v.as_array()) {
        for e in exp_env {
            if let Some(es) = e.as_str() {
                if !report.detected_env_vars.iter().any(|x| x == es) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "clean={} lanes={} compat={} native={} supported={} sh={} unsup={}",
            report.parsed_cleanly,
            report.total_lanes,
            report.compatibility_pct_x100,
            report.native_actions,
            report.supported_actions,
            report.custom_sh_actions,
            report.unsupported_actions
        ),
    ))
}

fn eval_init_scaffolder(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let platforms = fixture["platforms"]
        .as_array()
        .ok_or("init_scaffolder missing platforms array")?;
    let app_id = fixture.get("app_id").and_then(|v| v.as_str());
    let team_id = fixture.get("team_id").and_then(|v| v.as_str());

    let mut ok = true;
    let mut total_files = 0usize;
    let mut verified_platforms = Vec::new();

    for p_val in platforms {
        let p_str = p_val.as_str().unwrap_or("cross");
        let plat = InitPlatform::parse(p_str)?;
        let plan = scaffold_fastlane_project(plat, app_id, team_id);
        total_files += plan.files.len();

        // Parse-verify every generated file with our real parsers!
        if let Some(ff_src) = plan.files.get("fastlane/Fastfile") {
            let ff = parse_fastfile(ff_src)?;
            let lanes = list_lanes(&ff);
            if lanes.is_empty() {
                ok = false;
            }
            let mig = analyze_fastfile_migration(ff_src)?;
            if !mig.parsed_cleanly || mig.unsupported_actions != 0 {
                ok = false;
            }
        } else {
            ok = false;
        }
        if let Some(app_src) = plan.files.get("fastlane/Appfile") {
            let _ = parse_appfile(app_src)?;
        } else {
            ok = false;
        }
        if let Some(match_src) = plan.files.get("fastlane/Matchfile") {
            let _ = parse_matchfile(match_src)?;
        }
        if let Some(gym_src) = plan.files.get("fastlane/Gymfile") {
            let _ = parse_gymfile(gym_src)?;
        }
        if let Some(scan_src) = plan.files.get("fastlane/Scanfile") {
            let _ = parse_scanfile(scan_src)?;
        }
        if let Some(sup_src) = plan.files.get("fastlane/Supplyfile") {
            let _ = parse_supplyfile(sup_src)?;
        }
        if let Some(eo_src) = plan.files.get("fastlane/ExportOptions.plist") {
            let rep = parse_export_options_plist_bytes(eo_src.as_bytes())?;
            if !rep.valid {
                ok = false;
            }
        }
        if let Some(env_src) = plan.files.get("fastlane/.env.default") {
            let parsed_env = parse_dotenv(env_src)?;
            if parsed_env.is_empty() {
                ok = false;
            }
        }
        verified_platforms.push(format!("{p_str}:{}", plan.files.len()));
    }

    Ok((
        ok,
        format!(
            "platforms=[{}] total_files={total_files}",
            verified_platforms.join(",")
        ),
    ))
}

fn build_synthetic_ipa_from_json(
    cfg: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let app_name = cfg
        .get("app_name")
        .and_then(|v| v.as_str())
        .unwrap_or("MyApp.app");
    let info_plist_xml = cfg
        .get("info_plist_xml")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let info_as_bplist = cfg
        .get("info_plist_bplist")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut zw = ZipWriter::new();
    let parent_plist_bytes = if info_as_bplist {
        let pv = parse_xml_plist_value(info_plist_xml)?;
        encode_bplist(&pv)?
    } else {
        info_plist_xml.as_bytes().to_vec()
    };
    zw.add_deflated(
        format!("Payload/{app_name}/Info.plist"),
        &parent_plist_bytes,
    );

    let macho = build_macho_thin(MACHO_CPU_TYPE_ARM64, 0);
    zw.add_stored(format!("Payload/{app_name}/MyApp"), &macho);

    if let Some(fws) = cfg.get("frameworks").and_then(|v| v.as_array()) {
        for fw in fws {
            if let Some(name) = fw.as_str() {
                zw.add_stored(
                    format!("Payload/{app_name}/Frameworks/{name}/Info.plist"),
                    b"<plist version=\"1.0\"><dict/></plist>",
                );
            }
        }
    }

    if let Some(prov_xml) = cfg.get("mobileprovision_xml").and_then(|v| v.as_str()) {
        let cms = wrap_plist_in_cms_envelope(prov_xml);
        zw.add_deflated(format!("Payload/{app_name}/embedded.mobileprovision"), &cms);
    }

    if let Some(exts) = cfg.get("extensions").and_then(|v| v.as_array()) {
        for ext in exts {
            let ext_name = ext["name"].as_str().unwrap_or("Widget.appex");
            if ext
                .get("omit_info_plist")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                zw.add_stored(
                    format!("Payload/{app_name}/PlugIns/{ext_name}/WidgetBin"),
                    &macho,
                );
                continue;
            }
            let ext_xml = ext["info_plist_xml"].as_str().unwrap_or("");
            let ext_bplist = ext.get("bplist").and_then(|v| v.as_bool()).unwrap_or(false);
            let ext_bytes = if ext_bplist {
                let pv = parse_xml_plist_value(ext_xml)?;
                encode_bplist(&pv)?
            } else {
                ext_xml.as_bytes().to_vec()
            };
            zw.add_deflated(
                format!("Payload/{app_name}/PlugIns/{ext_name}/Info.plist"),
                &ext_bytes,
            );
        }
    }

    Ok(zw.finish())
}

fn build_corrupt_axml_bytes(mode: &str) -> Vec<u8> {
    match mode {
        "truncated_header" => vec![0x03, 0x00, 0x08, 0x00, 0x20, 0x00],
        "bad_chunk_size" => {
            let mut b = Vec::new();
            b.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
            b.extend_from_slice(&8u16.to_le_bytes());
            b.extend_from_slice(&20u32.to_le_bytes());
            // Chunk claiming size 999 > total_size
            b.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
            b.extend_from_slice(&28u16.to_le_bytes());
            b.extend_from_slice(&999u32.to_le_bytes());
            b.extend_from_slice(&[0u8; 4]);
            b
        }
        "excessive_depth" => {
            // Minimal valid string pool with 1 string "n", followed by 70 nested START_ELEMENTs
            let mut str_data = vec![1u8, 1u8, b'n', 0u8];
            let pool_size = 28 + 4 + str_data.len();
            let mut pool = Vec::new();
            pool.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
            pool.extend_from_slice(&28u16.to_le_bytes());
            pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
            pool.extend_from_slice(&1u32.to_le_bytes());
            pool.extend_from_slice(&0u32.to_le_bytes());
            pool.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF-8
            pool.extend_from_slice(&32u32.to_le_bytes());
            pool.extend_from_slice(&0u32.to_le_bytes());
            pool.extend_from_slice(&0u32.to_le_bytes()); // offset 0
            pool.append(&mut str_data);

            let mut body = pool;
            for i in 0..70u32 {
                body.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
                body.extend_from_slice(&16u16.to_le_bytes());
                body.extend_from_slice(&36u32.to_le_bytes());
                body.extend_from_slice(&(i + 1).to_le_bytes());
                body.extend_from_slice(&u32::MAX.to_le_bytes());
                body.extend_from_slice(&u32::MAX.to_le_bytes());
                body.extend_from_slice(&0u32.to_le_bytes()); // name idx 0 ("n")
                body.extend_from_slice(&20u16.to_le_bytes());
                body.extend_from_slice(&20u16.to_le_bytes());
                body.extend_from_slice(&0u16.to_le_bytes());
                body.extend_from_slice(&0u16.to_le_bytes());
                body.extend_from_slice(&0u16.to_le_bytes());
                body.extend_from_slice(&0u16.to_le_bytes());
            }
            let total = 8 + body.len();
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.extend_from_slice(&(total as u32).to_le_bytes());
            out.extend_from_slice(&body);
            out
        }
        "mismatched_end_tag" => {
            // Two strings: "manifest", "wrong"
            let mut str_data = Vec::new();
            let off0 = 0u32;
            str_data.extend_from_slice(&[8, 8]);
            str_data.extend_from_slice(b"manifest");
            str_data.push(0);
            let off1 = str_data.len() as u32;
            str_data.extend_from_slice(&[5, 5]);
            str_data.extend_from_slice(b"wrong");
            str_data.push(0);
            while !str_data.len().is_multiple_of(4) {
                str_data.push(0);
            }
            let strings_start = 28 + 8;
            let pool_size = strings_start + str_data.len();
            let mut body = Vec::new();
            body.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
            body.extend_from_slice(&28u16.to_le_bytes());
            body.extend_from_slice(&(pool_size as u32).to_le_bytes());
            body.extend_from_slice(&2u32.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&(1u32 << 8).to_le_bytes());
            body.extend_from_slice(&(strings_start as u32).to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&off0.to_le_bytes());
            body.extend_from_slice(&off1.to_le_bytes());
            body.extend_from_slice(&str_data);
            // START manifest
            body.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
            body.extend_from_slice(&16u16.to_le_bytes());
            body.extend_from_slice(&36u32.to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&u32::MAX.to_le_bytes());
            body.extend_from_slice(&u32::MAX.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&20u16.to_le_bytes());
            body.extend_from_slice(&20u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            // END wrong
            body.extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
            body.extend_from_slice(&16u16.to_le_bytes());
            body.extend_from_slice(&24u32.to_le_bytes());
            body.extend_from_slice(&2u32.to_le_bytes());
            body.extend_from_slice(&u32::MAX.to_le_bytes());
            body.extend_from_slice(&u32::MAX.to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());

            let total = 8 + body.len();
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.extend_from_slice(&(total as u32).to_le_bytes());
            out.extend_from_slice(&body);
            out
        }
        "unclosed_element" => {
            let mut str_data = vec![8, 8];
            str_data.extend_from_slice(b"manifest");
            str_data.push(0);
            while !str_data.len().is_multiple_of(4) {
                str_data.push(0);
            }
            let pool_size = 32 + str_data.len();
            let mut body = Vec::new();
            body.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
            body.extend_from_slice(&28u16.to_le_bytes());
            body.extend_from_slice(&(pool_size as u32).to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&(1u32 << 8).to_le_bytes());
            body.extend_from_slice(&32u32.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&str_data);
            body.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
            body.extend_from_slice(&16u16.to_le_bytes());
            body.extend_from_slice(&36u32.to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&u32::MAX.to_le_bytes());
            body.extend_from_slice(&u32::MAX.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&20u16.to_le_bytes());
            body.extend_from_slice(&20u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            let total = 8 + body.len();
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.extend_from_slice(&(total as u32).to_le_bytes());
            out.extend_from_slice(&body);
            out
        }
        "out_of_bounds_string_offset" => {
            let mut body = Vec::new();
            body.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
            body.extend_from_slice(&28u16.to_le_bytes());
            body.extend_from_slice(&36u32.to_le_bytes());
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&(1u32 << 8).to_le_bytes());
            body.extend_from_slice(&32u32.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&500u32.to_le_bytes()); // OOB offset!
            body.extend_from_slice(&[0u8; 4]);
            let total = 8 + body.len();
            let mut out = Vec::with_capacity(total);
            out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.extend_from_slice(&(total as u32).to_le_bytes());
            out.extend_from_slice(&body);
            out
        }
        _ => vec![0xff, 0xff, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00],
    }
}

fn eval_android_axml_inspect(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if let Some(corrupt_cases) = fixture.get("corrupt_cases").and_then(|v| v.as_array()) {
        let mut ok = true;
        let mut checked = 0usize;
        for case in corrupt_cases {
            let mode = case["mode"].as_str().unwrap_or("");
            let expected_sub = case["expected_error_contains"].as_str().unwrap_or("");
            let bytes = build_corrupt_axml_bytes(mode);
            match parse_axml_manifest(&bytes) {
                Ok(_) => {
                    ok = false;
                }
                Err(err) => {
                    checked += 1;
                    let msg = err.to_string();
                    if !expected_sub.is_empty() && !msg.contains(expected_sub) {
                        ok = false;
                    }
                }
            }
        }
        return Ok((
            ok,
            format!(
                "rejected_malformed_chunks={checked}/{}",
                corrupt_cases.len()
            ),
        ));
    }

    let encoding = match fixture
        .get("encoding")
        .and_then(|v| v.as_str())
        .unwrap_or("utf8")
    {
        "utf16le" | "utf16_le" => AxmlStringPoolEncoding::Utf16Le,
        _ => AxmlStringPoolEncoding::Utf8,
    };
    let spec: AxmlManifestSpec = serde_json::from_value(fixture["manifest"].clone())?;
    let axml_bytes = encode_axml_manifest(&spec, encoding);
    let min_target_sdk = fixture
        .get("min_target_sdk")
        .and_then(|v| v.as_i64())
        .unwrap_or(34);
    let wrap_in_apk = fixture
        .get("wrap_in_apk")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let report = if wrap_in_apk {
        let mut zw = ZipWriter::new();
        zw.add_deflated("AndroidManifest.xml", &axml_bytes);
        zw.add_stored("classes.dex", b"dex\n039\0");
        let apk_bytes = zw.finish();
        // Also ensure inspect_android_archive_bytes reflects permissions & debuggable
        let arch = inspect_android_archive_bytes(&apk_bytes, ZipLimits::default())?;
        let r = inspect_apk_axml_bytes(&apk_bytes, ZipLimits::default(), min_target_sdk)?;
        if arch.debuggable != r.manifest.debuggable || arch.permissions != r.manifest.permissions {
            return Ok((
                false,
                "archive inspection diverged from AXML parser".to_string(),
            ));
        }
        r
    } else {
        let info = parse_axml_manifest(&axml_bytes)?;
        validate_axml_manifest_release(&info, min_target_sdk)
    };

    let mut ok = true;
    if let Some(exp_enc) = fixture.get("expected_encoding").and_then(|v| v.as_str()) {
        let got_enc = match report.manifest.string_pool_encoding {
            AxmlStringPoolEncoding::Utf8 => "utf8",
            AxmlStringPoolEncoding::Utf16Le => "utf16_le",
        };
        ok &= got_enc == exp_enc;
    }
    if let Some(exp_pkg) = fixture.get("expected_package").and_then(|v| v.as_str()) {
        ok &= report.manifest.package_name.as_deref() == Some(exp_pkg);
    }
    if let Some(exp_vc) = fixture
        .get("expected_version_code")
        .and_then(|v| v.as_i64())
    {
        ok &= report.manifest.version_code == Some(exp_vc);
    }
    if let Some(exp_vn) = fixture
        .get("expected_version_name")
        .and_then(|v| v.as_str())
    {
        ok &= report.manifest.version_name.as_deref() == Some(exp_vn);
    }
    if let Some(exp_min) = fixture.get("expected_min_sdk").and_then(|v| v.as_i64()) {
        ok &= report.manifest.min_sdk_version == Some(exp_min);
    }
    if let Some(exp_target) = fixture.get("expected_target_sdk").and_then(|v| v.as_i64()) {
        ok &= report.manifest.target_sdk_version == Some(exp_target);
    }
    if let Some(exp_perms) = fixture
        .get("expected_permissions")
        .and_then(|v| v.as_array())
    {
        let expected: Vec<String> = exp_perms
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.manifest.permissions == expected;
    }
    if let Some(exp_dbg) = fixture.get("expected_debuggable").and_then(|v| v.as_bool()) {
        ok &= report.manifest.debuggable == Some(exp_dbg);
    }
    if let Some(exp_ready) = fixture
        .get("expected_release_ready")
        .and_then(|v| v.as_bool())
    {
        ok &= report.release_ready == exp_ready;
    }
    if let Some(exp_errs) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        for code in exp_errs.iter().filter_map(|v| v.as_str()) {
            ok &= report.errors.iter().any(|e| e.code == code);
        }
    }
    if let Some(exp_warns) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        for code in exp_warns.iter().filter_map(|v| v.as_str()) {
            ok &= report.warnings.iter().any(|w| w.code == code);
        }
    }

    Ok((
        ok,
        format!(
            "enc={:?} pkg={:?} vc={:?} debuggable={:?} perms={} ready={} errs={} warns={}",
            report.manifest.string_pool_encoding,
            report.manifest.package_name,
            report.manifest.version_code,
            report.manifest.debuggable,
            report.manifest.permissions.len(),
            report.release_ready,
            report.errors.len(),
            report.warnings.len()
        ),
    ))
}

fn eval_ipa_appex_itms_preflight(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Support single IPA or multi-variant export-compliance matrix
    if let Some(cases) = fixture.get("cases").and_then(|v| v.as_array()) {
        let mut ok = true;
        let mut summaries = Vec::new();
        for c in cases {
            let ipa_cfg = c["ipa"]
                .as_object()
                .ok_or("ipa_appex_itms_preflight case missing ipa object")?;
            let ipa_bytes = build_synthetic_ipa_from_json(ipa_cfg)?;
            let opts = IpaPreflightOptions {
                require_export_compliance: c
                    .get("require_export_compliance")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            };
            let report = validate_ipa_preflight_bytes(&ipa_bytes, ZipLimits::default(), &opts)?;
            if let Some(ev) = c.get("expected_valid").and_then(|v| v.as_bool()) {
                ok &= report.valid == ev;
            }
            if let Some(es) = c
                .get("expected_export_compliance_status")
                .and_then(|v| v.as_str())
            {
                let got = serde_json::to_value(report.export_compliance_status)?;
                ok &= got.as_str() == Some(es);
            }
            if let Some(codes) = c.get("expected_error_codes").and_then(|v| v.as_array()) {
                for code in codes.iter().filter_map(|v| v.as_str()) {
                    ok &= report.errors.iter().any(|e| e.code == code);
                }
            }
            if let Some(codes) = c.get("expected_warning_codes").and_then(|v| v.as_array()) {
                for code in codes.iter().filter_map(|v| v.as_str()) {
                    ok &= report.warnings.iter().any(|w| w.code == code);
                }
            }
            summaries.push(format!(
                "{:?}(valid={})",
                report.export_compliance_status, report.valid
            ));
        }
        return Ok((ok, summaries.join(", ")));
    }

    let ipa_cfg = fixture["ipa"]
        .as_object()
        .ok_or("ipa_appex_itms_preflight fixture missing ipa object")?;
    let ipa_bytes = build_synthetic_ipa_from_json(ipa_cfg)?;
    let opts = IpaPreflightOptions {
        require_export_compliance: fixture
            .get("require_export_compliance")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    let report = validate_ipa_preflight_bytes(&ipa_bytes, ZipLimits::default(), &opts)?;
    let arch = inspect_ipa_bytes(&ipa_bytes, ZipLimits::default())?;

    let mut ok = arch.app_extensions.len() == report.app_extensions.len();
    if let Some(ev) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        ok &= report.valid == ev;
    }
    if let Some(ec) = fixture
        .get("expected_extension_count")
        .and_then(|v| v.as_u64())
    {
        ok &= report.app_extensions.len() == ec as usize;
    }
    if let Some(itms) = fixture
        .get("expected_itms_codes")
        .and_then(|v| v.as_array())
    {
        for code in itms.iter().filter_map(|v| v.as_str()) {
            ok &= report
                .errors
                .iter()
                .any(|e| e.itms_code.as_deref() == Some(code));
        }
    }
    if let Some(errs) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        for code in errs.iter().filter_map(|v| v.as_str()) {
            ok &= report.errors.iter().any(|e| e.code == code);
        }
    }
    if let Some(keys) = fixture
        .get("expected_missing_usage_keys")
        .and_then(|v| v.as_array())
    {
        for k in keys.iter().filter_map(|v| v.as_str()) {
            ok &= report.errors.iter().any(|e| {
                e.itms_code.as_deref() == Some("ITMS-90683") && e.key.as_deref() == Some(k)
            });
        }
    }
    if let Some(es) = fixture
        .get("expected_export_compliance_status")
        .and_then(|v| v.as_str())
    {
        let got = serde_json::to_value(report.export_compliance_status)?;
        ok &= got.as_str() == Some(es);
    }

    let itms_found: Vec<&str> = report
        .errors
        .iter()
        .filter_map(|e| e.itms_code.as_deref())
        .collect();
    Ok((
        ok,
        format!(
            "valid={} exts={} itms=[{}] errs={} warns={}",
            report.valid,
            report.app_extensions.len(),
            itms_found.join(","),
            report.errors.len(),
            report.warnings.len()
        ),
    ))
}

fn eval_testflight_testers_csv(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if let Some(bad_cases) = fixture.get("malformed_cases").and_then(|v| v.as_array()) {
        let mut ok = true;
        let mut rejected = 0usize;
        for c in bad_cases {
            let csv = c["csv"].as_str().unwrap_or("");
            let sub = c["expected_error_contains"].as_str().unwrap_or("");
            match parse_testers_csv(csv, &[]) {
                Ok(_) => ok = false,
                Err(err) => {
                    rejected += 1;
                    if !sub.is_empty() && !err.to_string().contains(sub) {
                        ok = false;
                    }
                }
            }
        }
        return Ok((
            ok,
            format!("rejected_malformed_csv={rejected}/{}", bad_cases.len()),
        ));
    }

    let csv = fixture["csv"].as_str().unwrap_or("");
    let default_groups: Vec<String> = fixture
        .get("default_groups")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let report = parse_testers_csv(csv, &default_groups)?;

    let mut ok = true;
    if let Some(v) = fixture.get("expected_total_rows").and_then(|v| v.as_u64()) {
        ok &= report.total_rows == v as usize;
    }
    if let Some(v) = fixture.get("expected_valid_count").and_then(|v| v.as_u64()) {
        ok &= report.valid_count == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_duplicates_merged")
        .and_then(|v| v.as_u64())
    {
        ok &= report.duplicates_merged == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_invalid_count")
        .and_then(|v| v.as_u64())
    {
        ok &= report.invalid_count == v as usize;
    }
    if let Some(exp_testers) = fixture.get("expected_testers").and_then(|v| v.as_array()) {
        ok &= report.testers.len() == exp_testers.len();
        for (got, exp) in report.testers.iter().zip(exp_testers.iter()) {
            if let Some(email) = exp.get("email").and_then(|v| v.as_str()) {
                ok &= got.email == email;
            }
            if let Some(first) = exp.get("first_name").and_then(|v| v.as_str()) {
                ok &= got.first_name.as_deref() == Some(first);
            }
            if let Some(last) = exp.get("last_name").and_then(|v| v.as_str()) {
                ok &= got.last_name.as_deref() == Some(last);
            }
            if let Some(groups) = exp.get("groups").and_then(|v| v.as_array()) {
                let exp_g: Vec<String> = groups
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                ok &= got.groups == exp_g;
            }
        }
    }

    Ok((
        ok,
        format!(
            "rows={} valid={} dups={} invalid={}",
            report.total_rows, report.valid_count, report.duplicates_merged, report.invalid_count
        ),
    ))
}

fn eval_testflight_testers_sync_http(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (priv_pem, pub_pem) = es256_generate_keypair_pem()?;
    let jwt = AppStoreConnectJwtConfig {
        key_id: "KIDPASS7".to_string(),
        issuer_id: "00000000-1111-2222-3333-444444444444".to_string(),
        issued_at: 1_735_689_600,
        ttl_seconds: 600,
        scope: Vec::new(),
    }
    .sign_es256_pem(&priv_pem)?;

    let beta_groups: Vec<(String, String, bool)> = fixture
        .get("beta_groups")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|g| {
                    (
                        g["id"].as_str().unwrap_or("").to_string(),
                        g["name"].as_str().unwrap_or("").to_string(),
                        g.get("is_internal")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let seeded_beta_testers: Vec<(String, String)> = fixture
        .get("seeded_beta_testers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|t| {
                    (
                        t["id"].as_str().unwrap_or("").to_string(),
                        t["email"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let transient_faults: Vec<TransientFault> = fixture
        .get("transient_faults")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|f| TransientFault {
                    method: f["method"].as_str().unwrap_or("POST").to_string(),
                    path_contains: f["path_contains"].as_str().unwrap_or("").to_string(),
                    status_code: f["status_code"].as_u64().unwrap_or(429) as u16,
                    retry_after: f
                        .get("retry_after")
                        .and_then(|v| v.as_str())
                        .map(String::from),
                    remaining: f["count"].as_u64().unwrap_or(1) as usize,
                })
                .collect()
        })
        .unwrap_or_default();

    let page_size = fixture
        .get("page_size")
        .and_then(|v| v.as_u64())
        .unwrap_or(50) as usize;

    let server = start_stateful_asc_mock_with_config(AscMockConfig {
        expected_public_key_pem: Some(pub_pem),
        chunk_size: 1024,
        page_size,
        beta_groups,
        seeded_builds: Vec::new(),
        seeded_beta_testers,
        transient_faults,
    })?;

    let client =
        AppStoreConnectClient::new(server.base_url(), jwt).with_retry_policy(RetryPolicy {
            max_retries: 4,
            base_backoff_ms: 1,
            max_backoff_ms: 5,
            ..RetryPolicy::default()
        });

    let params = TestFlightBulkSyncParams {
        bundle_id: fixture["bundle_id"]
            .as_str()
            .unwrap_or("com.example.app")
            .to_string(),
        csv_source: fixture["csv"].as_str().unwrap_or("").to_string(),
        default_groups: fixture
            .get("default_groups")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        fail_on_invalid_rows: fixture
            .get("fail_on_invalid_rows")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };

    if let Some(exp_err) = fixture
        .get("expected_error_contains")
        .and_then(|v| v.as_str())
    {
        let res = sync_testflight_testers_csv(&client, &params);
        let recorded = server.finish();
        let ok = match res {
            Ok(_) => false,
            Err(e) => {
                let mut m = e.to_string().contains(exp_err);
                if let Some(max_reqs) = fixture
                    .get("expected_max_http_requests")
                    .and_then(|v| v.as_u64())
                {
                    m &= recorded.len() <= max_reqs as usize;
                }
                m
            }
        };
        return Ok((
            ok,
            format!("expected_error_matched={ok} http_reqs={}", recorded.len()),
        ));
    }

    let res = sync_testflight_testers_csv(&client, &params)?;
    let recorded = server.finish();

    let mut ok = true;
    if let Some(v) = fixture
        .get("expected_created_count")
        .and_then(|v| v.as_u64())
    {
        ok &= res.created_count == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_already_exists_count")
        .and_then(|v| v.as_u64())
    {
        ok &= res.already_exists_count == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_groups_updated_count")
        .and_then(|v| v.as_u64())
    {
        ok &= res.groups_updated_count == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_failed_count")
        .and_then(|v| v.as_u64())
    {
        ok &= res.failed_count == v as usize;
    }
    if let Some(v) = fixture.get("expected_min_retries").and_then(|v| v.as_u64()) {
        ok &= res.total_retries >= v as usize;
    }
    if let Some(status_map) = fixture
        .get("expected_statuses_by_email")
        .and_then(|v| v.as_object())
    {
        for (email, exp_st) in status_map {
            let found = res.outcomes.iter().find(|o| o.email == *email);
            if let Some(o) = found {
                let got_st = serde_json::to_value(o.status)?;
                ok &= got_st.as_str() == exp_st.as_str();
            } else {
                ok = false;
            }
        }
    }

    Ok((
        ok,
        format!(
            "created={} exists={} grp_upd={} retries={} http_reqs={}",
            res.created_count,
            res.already_exists_count,
            res.groups_updated_count,
            res.total_retries,
            recorded.len()
        ),
    ))
}

fn eval_fastfile_call_graph(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ff = if let Some(files) = fixture.get("files").and_then(|v| v.as_object()) {
        let mut map = BTreeMap::new();
        for (k, v) in files {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            }
        }
        let entry = fixture["entry"].as_str().unwrap_or("Fastfile");
        parse_fastfile_with_imports(entry, &map)?
    } else {
        let src = fixture["fastfile"].as_str().unwrap_or("");
        parse_fastfile(src)?
    };

    let cg1 = analyze_fastfile_call_graph(&ff);
    let cg2 = analyze_fastfile_call_graph(&ff);
    let dot1 = format_call_graph_dot(&cg1);
    let dot2 = format_call_graph_dot(&cg2);

    let mut ok = cg1 == cg2 && dot1 == dot2;

    if let Some(v) = fixture.get("expected_total_lanes").and_then(|v| v.as_u64()) {
        ok &= cg1.total_lanes == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_public_lanes")
        .and_then(|v| v.as_u64())
    {
        ok &= cg1.public_lanes == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_private_lanes")
        .and_then(|v| v.as_u64())
    {
        ok &= cg1.private_lanes == v as usize;
    }
    if let Some(v) = fixture.get("expected_edge_count").and_then(|v| v.as_u64()) {
        ok &= cg1.edge_count == v as usize;
    }
    if let Some(v) = fixture.get("expected_has_cycles").and_then(|v| v.as_bool()) {
        ok &= cg1.has_cycles == v;
    }
    if let Some(exp_cycles) = fixture.get("expected_cycles").and_then(|v| v.as_array()) {
        let parsed_exp: Vec<Vec<String>> = exp_cycles
            .iter()
            .filter_map(|arr| {
                arr.as_array().map(|inner| {
                    inner
                        .iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect()
                })
            })
            .collect();
        ok &= cg1.cycles == parsed_exp;
    }
    if let Some(exp_dead) = fixture
        .get("expected_unreachable_private_lanes")
        .and_then(|v| v.as_array())
    {
        let expected: Vec<String> = exp_dead
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= cg1.unreachable_private_lanes == expected;
    }
    if let Some(exp_actions) = fixture
        .get("expected_action_counts")
        .and_then(|v| v.as_object())
    {
        for (act, cnt) in exp_actions {
            ok &= cg1.action_inventory.get(act).copied() == cnt.as_u64().map(|n| n as usize);
        }
    }
    if let Some(exp_hooks) = fixture
        .get("expected_hook_calls")
        .and_then(|v| v.as_object())
    {
        for (hook, targets) in exp_hooks {
            let expected: Vec<String> = targets
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            ok &= cg1.hook_calls.get(hook) == Some(&expected);
        }
    }
    if let Some(dot_needles) = fixture
        .get("expected_dot_contains")
        .and_then(|v| v.as_array())
    {
        for needle in dot_needles.iter().filter_map(|v| v.as_str()) {
            ok &= dot1.contains(needle);
        }
    }

    Ok((
        ok,
        format!(
            "lanes={}(pub={},priv={}) edges={} cycles={} dead_priv={} actions={}",
            cg1.total_lanes,
            cg1.public_lanes,
            cg1.private_lanes,
            cg1.edge_count,
            cg1.cycles.len(),
            cg1.unreachable_private_lanes.len(),
            cg1.action_inventory.len()
        ),
    ))
}

fn eval_fixture(
    fixture: serde_json::Value,
    run_external_openssl: bool,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let kind = fixture
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("lane_plan");
    match kind {
        "lane_plan" => eval_lane_plan(&fixture),
        "plist_bump" => eval_plist_bump(&fixture),
        "gradle_bump" => eval_gradle_bump(&fixture),
        "jwt_es256" => eval_jwt_es256(&fixture),
        "jwt_es256_real" => eval_jwt_es256_real(&fixture),
        "jwt_rs256_oauth" => eval_jwt_rs256_oauth(&fixture),
        "match_vault_openssl" => eval_match_vault_openssl(&fixture, run_external_openssl),
        "mobileprovision" => eval_mobileprovision(&fixture),
        "metadata_validate" => eval_metadata_validate(&fixture),
        "build_log_parse" => eval_build_log_parse(&fixture),
        "dotenv_precedence" => eval_dotenv_precedence(&fixture),
        "http_mock_testflight" => eval_http_mock(&fixture, true),
        "http_mock_google_play" => eval_http_mock(&fixture, false),
        "stateful_http_testflight" => eval_stateful_testflight(&fixture),
        "stateful_http_google_play" => eval_stateful_google_play(&fixture),
        "ipa_inspect" => eval_ipa_inspect(&fixture),
        "android_archive_inspect" => eval_android_archive_inspect(&fixture),
        "archive_security" => eval_archive_security(&fixture),
        "stateful_testflight_full" => eval_stateful_testflight_full(&fixture),
        "stateful_google_play_full" => eval_stateful_google_play_full(&fixture),
        "fastfile_imports" => eval_fastfile_imports(&fixture),
        "build_cmd_argv" => eval_build_cmd_argv(&fixture),
        "cobertura_junit_agg" => eval_cobertura_junit_agg(&fixture),
        "pbxproj_mutation" => eval_pbxproj_mutation(&fixture),
        "x509_parse" => eval_x509_parse(&fixture, run_external_openssl),
        "signing_verify" => eval_signing_verify(&fixture),
        "deliver_preflight" => eval_deliver_preflight(&fixture),
        "changelog_commits" => eval_changelog_commits(&fixture),
        "lane_return_and_ci" => eval_lane_return_and_ci(&fixture),
        "slack_live_webhook" => eval_slack_live_webhook(&fixture),
        "secret_redaction_audit" => eval_secret_redaction_audit(&fixture),
        "privacy_manifest" => eval_privacy_manifest(&fixture),
        "export_options" => eval_export_options(&fixture),
        "apk_manifest_verify" => eval_apk_manifest_verify(&fixture),
        "gradle_config" => eval_gradle_config(&fixture),
        "google_play_deobfuscation" => eval_google_play_deobfuscation(&fixture),
        "config_ecosystem" => eval_config_ecosystem(&fixture),
        "ci_annotations" => eval_ci_annotations(&fixture),
        "doctor_preflight" => eval_doctor_preflight(&fixture),
        "coverage_gate" => eval_coverage_gate(&fixture),
        "appicon_validate" => eval_appicon_validate(&fixture),
        "entitlements_validate" => eval_entitlements_validate(&fixture),
        "google_play_rollout_lifecycle" => eval_google_play_rollout_lifecycle(&fixture),
        "google_play_inapp_products" => eval_google_play_inapp_products(&fixture),
        "fastfile_migrate" => eval_fastfile_migrate(&fixture),
        "init_scaffolder" => eval_init_scaffolder(&fixture),
        "android_axml_inspect" => eval_android_axml_inspect(&fixture),
        "ipa_appex_itms_preflight" => eval_ipa_appex_itms_preflight(&fixture),
        "testflight_testers_csv" => eval_testflight_testers_csv(&fixture),
        "testflight_testers_sync_http" => eval_testflight_testers_sync_http(&fixture),
        "fastfile_call_graph" => eval_fastfile_call_graph(&fixture),
        "aab_protobuf_inspect" => eval_aab_protobuf_inspect(&fixture),
        "macho_dsym_verify" => eval_macho_dsym_verify(&fixture),
        "store_diff_plan" => eval_store_diff_plan(&fixture),
        "store_diff_sync_http" => eval_store_diff_sync_http(&fixture),
        "semver_changelog" => eval_semver_changelog(&fixture),
        "release_publish_http" => eval_release_publish_http(&fixture),
        "e2e_release_pipeline" => eval_e2e_release_pipeline(&fixture),
        "asc_release_lifecycle" => eval_asc_release_lifecycle(&fixture),
        "play_governance_release" => eval_play_governance_release(&fixture),
        "audit_deps" => eval_audit_deps(&fixture),
        "cyclonedx_sbom" => eval_cyclonedx_sbom(&fixture),
        "e2e_governed_release" => eval_e2e_governed_release(&fixture),
        "xcarchive_inspect" => eval_xcarchive_inspect(&fixture),
        "storekit_audit" => eval_storekit_audit(&fixture),
        "aab_feature_delivery" => eval_aab_feature_delivery(&fixture),
        "ci_gen_workflow" => eval_ci_gen_workflow(&fixture),
        "e2e_preupload_readiness" => eval_e2e_preupload_readiness(&fixture),
        "provisioning_matrix" => eval_provisioning_matrix(&fixture),
        "screenshot_preflight" => eval_screenshot_preflight(&fixture),
        "release_train" => eval_release_train(&fixture),
        "e2e_pass11_release_readiness" => eval_e2e_pass11(&fixture),
        "inspect_ipa_detailed" => eval_inspect_ipa_detailed(&fixture),
        "inspect_apk_detailed" => eval_inspect_apk_detailed(&fixture),
        "diff_builds" => eval_diff_builds(&fixture),
        "proguard_retrace" => eval_proguard_retrace(&fixture),
        "sarif_audit" => eval_sarif_audit(&fixture),
        "e2e_pass12" => eval_e2e_pass12(&fixture),
        "l10n_audit" => eval_l10n_audit(&fixture),
        "xliff_export" => eval_xliff_export(&fixture),
        "deeplinks_verify" => eval_deeplinks_verify(&fixture),
        "e2e_pass13" => eval_e2e_pass13(&fixture),
        other => Err(format!("unknown fixture kind: {other}").into()),
    }
}

// ===========================================================================
// Pass 8 Parity Evaluators
// ===========================================================================

fn parse_split_dim_kind(raw: &str) -> SplitDimensionKind {
    match raw {
        "abi" => SplitDimensionKind::Abi,
        "screen_density" => SplitDimensionKind::ScreenDensity,
        "language" => SplitDimensionKind::Language,
        "texture_compression_format" => SplitDimensionKind::TextureCompressionFormat,
        "device_tier" => SplitDimensionKind::DeviceTier,
        "country_set" => SplitDimensionKind::CountrySet,
        _ => SplitDimensionKind::Unspecified,
    }
}

fn build_synthetic_aab_proto_from_json(
    cfg: &serde_json::Map<String, serde_json::Value>,
) -> Vec<u8> {
    let perms: Vec<String> = cfg
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let components: Vec<AabManifestComponent> = cfg
        .get("components")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .map(|c| AabManifestComponent {
                    kind: c["kind"].as_str().unwrap_or("activity").to_string(),
                    name: c.get("name").and_then(|v| v.as_str()).map(String::from),
                    exported: c.get("exported").and_then(|v| v.as_bool()),
                    has_intent_filter: c
                        .get("has_intent_filter")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                })
                .collect()
        })
        .unwrap_or_default();
    let manifest_spec = AabManifestSpec {
        package_name: cfg
            .get("package_name")
            .and_then(|v| v.as_str())
            .map(String::from),
        version_code: cfg.get("version_code").and_then(|v| v.as_i64()),
        version_name: cfg
            .get("version_name")
            .and_then(|v| v.as_str())
            .map(String::from),
        min_sdk_version: cfg.get("min_sdk_version").and_then(|v| v.as_i64()),
        target_sdk_version: cfg.get("target_sdk_version").and_then(|v| v.as_i64()),
        compile_sdk_version: cfg.get("compile_sdk_version").and_then(|v| v.as_i64()),
        debuggable: cfg.get("debuggable").and_then(|v| v.as_bool()),
        allow_backup: cfg.get("allow_backup").and_then(|v| v.as_bool()),
        uses_cleartext_traffic: cfg.get("uses_cleartext_traffic").and_then(|v| v.as_bool()),
        application_name: cfg
            .get("application_name")
            .and_then(|v| v.as_str())
            .map(String::from),
        permissions: perms,
        components,
    };
    let manifest_pb = encode_aapt_manifest(&manifest_spec);

    let mut zw = ZipWriter::new();
    let sign_archive = cfg.get("signed").and_then(|v| v.as_bool()).unwrap_or(true);
    let mut signed_entries: Vec<(String, Vec<u8>)> = Vec::new();
    signed_entries.push((
        "base/manifest/AndroidManifest.xml".to_string(),
        manifest_pb.clone(),
    ));
    zw.add_stored("base/manifest/AndroidManifest.xml", &manifest_pb);

    if let Some(bc) = cfg.get("bundle_config").and_then(|v| v.as_object()) {
        let dims: Vec<BundleSplitDimension> = bc
            .get("split_dimensions")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .map(|d| BundleSplitDimension {
                        dimension: parse_split_dim_kind(d["dimension"].as_str().unwrap_or("abi")),
                        negate: d.get("negate").and_then(|v| v.as_bool()).unwrap_or(false),
                        suffix_stripping_enabled: d
                            .get("suffix_stripping_enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        default_suffix: d
                            .get("default_suffix")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let globs: Vec<String> = bc
            .get("uncompressed_globs")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let btype = match bc.get("bundle_type").and_then(|v| v.as_str()) {
            Some("asset_only") => BundleType::AssetOnly,
            _ => BundleType::Regular,
        };
        let pb_bytes = encode_bundle_config_detailed(&BundleConfigDetails {
            bundletool_version: bc
                .get("bundletool_version")
                .and_then(|v| v.as_str())
                .map(String::from),
            bundle_type: btype,
            split_dimensions: dims,
            split_abi_enabled: true,
            split_density_enabled: true,
            split_language_enabled: true,
            uncompress_native_libraries: bc
                .get("uncompress_native_libraries")
                .and_then(|v| v.as_bool()),
            uncompress_dex_files: bc.get("uncompress_dex_files").and_then(|v| v.as_bool()),
            uncompressed_globs: globs,
            install_time_asset_compression: bc
                .get("install_time_asset_compression")
                .and_then(|v| v.as_str())
                .map(String::from),
        });
        signed_entries.push(("BundleConfig.pb".to_string(), pb_bytes.clone()));
        zw.add_stored("BundleConfig.pb", &pb_bytes);
    }

    if let Some(mods) = cfg.get("extra_modules").and_then(|v| v.as_array()) {
        for m in mods.iter().filter_map(|v| v.as_str()) {
            let p = format!("{m}/manifest/AndroidManifest.xml");
            signed_entries.push((p.clone(), manifest_pb.clone()));
            zw.add_stored(&p, &manifest_pb);
        }
    }
    if let Some(abis) = cfg.get("native_abis").and_then(|v| v.as_array()) {
        for abi in abis.iter().filter_map(|v| v.as_str()) {
            let p = format!("base/lib/{abi}/libnative.so");
            let data = b"\x7fELF-SYNTHETIC".to_vec();
            signed_entries.push((p.clone(), data.clone()));
            zw.add_stored(&p, &data);
        }
    }
    if sign_archive {
        let refs: Vec<(&str, &[u8])> = signed_entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let (mf, sf) = build_jar_manifest_and_sf(&refs, false);
        zw.add_stored("META-INF/MANIFEST.MF", &mf);
        zw.add_stored("META-INF/CERT.SF", &sf);
        zw.add_stored("META-INF/CERT.RSA", b"CERT-BLOCK");
    }
    zw.finish()
}

fn eval_aab_protobuf_inspect(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mode = fixture
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("aab_inspect");

    if mode == "wire_roundtrip" {
        let mut enc = ProtoEncoder::new();
        enc.write_varint_field(1, 150);
        enc.write_fixed64_field(2, 0x1122_3344_5566_7788);
        enc.write_string_field(3, "android.bundle");
        enc.write_fixed32_field(4, 0xfeed_face);
        enc.write_sint32_field(5, -999);
        enc.write_sint64_field(6, -9_876_543_210);
        enc.write_packed_varints(7, &[0, 1, 127, 128, 16384]);

        let mut dec = ProtoDecoder::new(enc.as_bytes());
        let mut decoded_count = 0usize;
        let mut ok = true;
        while let Some(f) = dec.read_field()? {
            decoded_count += 1;
            match (f.field_number, f.wire_type, f.value) {
                (1, WireType::Varint, ProtoValue::Varint(150)) => {}
                (2, WireType::Fixed64, ProtoValue::Fixed64(0x1122_3344_5566_7788)) => {}
                (3, WireType::LengthDelimited, ProtoValue::Bytes(b"android.bundle")) => {}
                (4, WireType::Fixed32, ProtoValue::Fixed32(0xfeed_face)) => {}
                (5, WireType::Varint, ProtoValue::Varint(v)) => {
                    ok &=
                        decode_zigzag32(v as u32) == -999 && v == u64::from(encode_zigzag32(-999));
                }
                (6, WireType::Varint, ProtoValue::Varint(v)) => {
                    ok &= decode_zigzag64(v) == -9_876_543_210
                        && v == encode_zigzag64(-9_876_543_210);
                }
                (7, WireType::LengthDelimited, ProtoValue::Bytes(packed)) => {
                    let vals = ProtoDecoder::decode_packed_varints(packed)?;
                    ok &= vals == vec![0, 1, 127, 128, 16384];
                }
                _ => ok = false,
            }
        }
        // Also verify resource_id fallback when attribute name is empty
        let mut res_only = ProtoEncoder::new();
        res_only.write_submessage(1, |m| {
            m.write_string_field(3, "manifest");
            m.write_submessage(4, |a| {
                a.write_string_field(2, "package");
                a.write_string_field(3, "com.example.resid");
            });
            m.write_submessage(4, |a| {
                a.write_varint_field(5, 0x0101_021b); // versionCode by resource_id only
                a.write_submessage(6, |it| {
                    it.write_submessage(7, |p| p.write_varint_field(6, 777));
                });
            });
        });
        let parsed = parse_aapt_manifest(res_only.as_bytes())?;
        ok &= decoded_count == 7
            && parsed.package_name.as_deref() == Some("com.example.resid")
            && parsed.version_code == Some(777);
        return Ok((
            ok,
            format!(
                "wire_fields={decoded_count} resid_vc={:?}",
                parsed.version_code
            ),
        ));
    }

    if mode == "adversarial" {
        let mut rejected = 0usize;
        let cases: Vec<Vec<u8>> = vec![
            // 11-byte varint overflow
            vec![
                0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
            ],
            // Truncated length-delimited field (declares len 50, has 2)
            vec![0x0a, 50, 0x41, 0x42],
            // Invalid wire type 6
            vec![(1 << 3) | 6, 0x00],
            // Field number 0
            vec![0x00, 0x01],
            // Deeply nested XmlNode exceeding MAX_PROTO_DEPTH (32)
            {
                let mut cur = Vec::new();
                for _ in 0..40 {
                    let mut e = ProtoEncoder::new();
                    e.write_bytes_field(1, &cur);
                    cur = e.into_bytes();
                }
                cur
            },
        ];
        for buf in &cases {
            if parse_aapt_manifest(buf).is_err() {
                rejected += 1;
            }
        }
        let ok = rejected == cases.len();
        return Ok((
            ok,
            format!("adversarial_rejected={rejected}/{}", cases.len()),
        ));
    }

    if mode == "bundle_config_only" {
        let bc = fixture
            .get("bundle_config")
            .and_then(|v| v.as_object())
            .ok_or("missing bundle_config")?;
        let dims: Vec<BundleSplitDimension> = bc
            .get("split_dimensions")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .map(|d| BundleSplitDimension {
                        dimension: parse_split_dim_kind(d["dimension"].as_str().unwrap_or("abi")),
                        negate: d.get("negate").and_then(|v| v.as_bool()).unwrap_or(false),
                        suffix_stripping_enabled: d
                            .get("suffix_stripping_enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        default_suffix: d
                            .get("default_suffix")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let pb = encode_bundle_config_detailed(&BundleConfigDetails {
            bundletool_version: bc
                .get("bundletool_version")
                .and_then(|v| v.as_str())
                .map(String::from),
            bundle_type: match bc.get("bundle_type").and_then(|v| v.as_str()) {
                Some("asset_only") => BundleType::AssetOnly,
                _ => BundleType::Regular,
            },
            split_dimensions: dims,
            split_abi_enabled: true,
            split_density_enabled: true,
            split_language_enabled: true,
            uncompress_native_libraries: bc
                .get("uncompress_native_libraries")
                .and_then(|v| v.as_bool()),
            uncompress_dex_files: bc.get("uncompress_dex_files").and_then(|v| v.as_bool()),
            uncompressed_globs: bc
                .get("uncompressed_globs")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            install_time_asset_compression: bc
                .get("install_time_asset_compression")
                .and_then(|v| v.as_str())
                .map(String::from),
        });
        let dec = parse_bundle_config_detailed(&pb)?;
        let mut ok = true;
        if let Some(exp) = fixture.get("expected_split_abi").and_then(|v| v.as_bool()) {
            ok &= dec.split_abi_enabled == exp;
        }
        if let Some(exp) = fixture
            .get("expected_split_density")
            .and_then(|v| v.as_bool())
        {
            ok &= dec.split_density_enabled == exp;
        }
        if let Some(exp) = fixture
            .get("expected_split_language")
            .and_then(|v| v.as_bool())
        {
            ok &= dec.split_language_enabled == exp;
        }
        if let Some(exp) = fixture.get("expected_bundle_type").and_then(|v| v.as_str()) {
            let got = serde_json::to_value(dec.bundle_type)?;
            ok &= got.as_str() == Some(exp);
        }
        if let Some(exp) = fixture
            .get("expected_uncompress_native_libs")
            .and_then(|v| v.as_bool())
        {
            ok &= dec.uncompress_native_libraries == Some(exp);
        }
        if let Some(exp) = fixture.get("expected_dim_count").and_then(|v| v.as_u64()) {
            ok &= dec.split_dimensions.len() == exp as usize;
        }
        return Ok((
            ok,
            format!(
                "bt={:?} abi={} density={} lang={} dims={}",
                dec.bundletool_version,
                dec.split_abi_enabled,
                dec.split_density_enabled,
                dec.split_language_enabled,
                dec.split_dimensions.len()
            ),
        ));
    }

    let aab_cfg = fixture
        .get("aab")
        .and_then(|v| v.as_object())
        .ok_or("missing aab object")?;
    let aab_bytes = build_synthetic_aab_proto_from_json(aab_cfg);
    let rep = inspect_aab_protobuf_bytes(&aab_bytes, ZipLimits::default())?;
    let min_sdk = fixture
        .get("min_target_sdk")
        .and_then(|v| v.as_i64())
        .unwrap_or(34);
    let preflight = validate_aab_release(&rep, min_sdk);
    // Also cross-check archive::inspect_android_archive_bytes parity
    let arch_rep = inspect_android_archive_bytes(&aab_bytes, ZipLimits::default())?;

    let mut ok = arch_rep.package_name == rep.manifest.package_name
        && arch_rep.version_code == rep.manifest.version_code
        && arch_rep.debuggable == rep.manifest.debuggable;
    if let Some(v) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        ok &= preflight.valid == v;
    }
    if let Some(v) = fixture.get("expected_package").and_then(|v| v.as_str()) {
        ok &= rep.manifest.package_name.as_deref() == Some(v);
    }
    if let Some(v) = fixture
        .get("expected_version_code")
        .and_then(|v| v.as_i64())
    {
        ok &= rep.manifest.version_code == Some(v);
    }
    if let Some(v) = fixture.get("expected_debuggable").and_then(|v| v.as_bool()) {
        ok &= rep.manifest.debuggable == Some(v);
    }
    if let Some(v) = fixture
        .get("expected_permission_count")
        .and_then(|v| v.as_u64())
    {
        ok &= rep.manifest.permissions.len() == v as usize;
    }
    if let Some(codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        for c in codes.iter().filter_map(|x| x.as_str()) {
            ok &= preflight.errors.iter().any(|e| e.code == c);
        }
    }
    if let Some(codes) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        for c in codes.iter().filter_map(|x| x.as_str()) {
            ok &= preflight.warnings.iter().any(|w| w.code == c);
        }
    }
    if let Some(exp_mods) = fixture.get("expected_modules").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_mods
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect();
        ok &= rep.modules == exp;
    }
    if let Some(exp_abis) = fixture.get("expected_abis").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_abis
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect();
        ok &= rep.native_abis == exp;
    }

    Ok((
        ok,
        format!(
            "pkg={:?} vc={:?} valid={} errs={} warns={} mods={} abis={}",
            rep.manifest.package_name,
            rep.manifest.version_code,
            preflight.valid,
            preflight.errors.len(),
            preflight.warnings.len(),
            rep.modules.len(),
            rep.native_abis.len()
        ),
    ))
}

fn slice_spec_from_json(
    obj: &serde_json::Value,
    default_filetype: MachoFileType,
) -> Result<MachoSliceSpec, Box<dyn std::error::Error>> {
    let arch = obj["arch"].as_str().unwrap_or("arm64");
    let (cputype, cpusubtype) = match arch {
        "arm64e" => (CPU_TYPE_ARM64, 2),
        "x86_64" => (CPU_TYPE_X86_64, 3),
        _ => (CPU_TYPE_ARM64, 0),
    };
    let filetype = match obj.get("filetype").and_then(|v| v.as_str()) {
        Some("execute") => MachoFileType::Execute,
        Some("dylib") => MachoFileType::Dylib,
        Some("dsym") => MachoFileType::Dsym,
        _ => default_filetype,
    };
    let uuid = match obj.get("uuid").and_then(|v| v.as_str()) {
        Some(s) => Some(parse_macho_uuid_str(s)?),
        None => None,
    };
    let build_version = obj
        .get("build_version")
        .and_then(|v| v.as_object())
        .map(|bv| {
            let plat = bv["platform_id"].as_u64().unwrap_or(2) as u32;
            let minos = (
                bv["minos"][0].as_u64().unwrap_or(15) as u16,
                bv["minos"][1].as_u64().unwrap_or(0) as u8,
                bv["minos"][2].as_u64().unwrap_or(0) as u8,
            );
            let sdk = (
                bv["sdk"][0].as_u64().unwrap_or(18) as u16,
                bv["sdk"][1].as_u64().unwrap_or(0) as u8,
                bv["sdk"][2].as_u64().unwrap_or(0) as u8,
            );
            let tools = bv
                .get("tools")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .map(|t| {
                            (
                                t["id"].as_u64().unwrap_or(2) as u32,
                                (
                                    t["ver"][0].as_u64().unwrap_or(6) as u16,
                                    t["ver"][1].as_u64().unwrap_or(0) as u8,
                                    t["ver"][2].as_u64().unwrap_or(0) as u8,
                                ),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            MachoBuildVersionSpec {
                platform_id: plat,
                minos,
                sdk,
                tools,
            }
        });
    let encryption = obj
        .get("cryptid")
        .and_then(|v| v.as_u64())
        .map(|cid| (0x4000u32, 0x8000u32, cid as u32));
    let has_sig = obj
        .get("code_signature")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    Ok(MachoSliceSpec {
        cputype,
        cpusubtype,
        filetype,
        flags: MH_TWOLEVEL | MH_PIE,
        uuid,
        build_version,
        encryption,
        code_signature: if has_sig {
            Some((0x10000, 0x2000))
        } else {
            None
        },
    })
}

fn build_macho_from_slice_list(
    slices: &[serde_json::Value],
    default_ft: MachoFileType,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut specs = Vec::new();
    for s in slices {
        specs.push(slice_spec_from_json(s, default_ft)?);
    }
    if specs.len() == 1 {
        Ok(build_macho_64(&specs[0]))
    } else {
        Ok(build_macho_fat_from_slices(&specs))
    }
}

fn build_synthetic_ipa_and_dsym_from_json(
    cfg: &serde_json::Map<String, serde_json::Value>,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let app_name = cfg
        .get("app_name")
        .and_then(|v| v.as_str())
        .unwrap_or("DemoApp");
    let bundle_id = cfg
        .get("bundle_id")
        .and_then(|v| v.as_str())
        .unwrap_or("com.example.demo");
    let short_ver = cfg
        .get("short_version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0.0");
    let build_ver = cfg
        .get("build_version")
        .and_then(|v| v.as_str())
        .unwrap_or("100");

    let main_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>{bundle_id}</string>
  <key>CFBundleExecutable</key><string>{app_name}</string>
  <key>CFBundleShortVersionString</key><string>{short_ver}</string>
  <key>CFBundleVersion</key><string>{build_ver}</string>
  <key>ITSAppUsesNonExemptEncryption</key><false/>
</dict></plist>"#
    );

    let mut ipa_w = ZipWriter::new();
    ipa_w.add_stored(
        format!("Payload/{app_name}.app/Info.plist"),
        main_plist.as_bytes(),
    );
    let main_slices = cfg["ipa_main_slices"]
        .as_array()
        .ok_or("missing ipa_main_slices")?;
    let main_bin = build_macho_from_slice_list(main_slices, MachoFileType::Execute)?;
    ipa_w.add_stored(format!("Payload/{app_name}.app/{app_name}"), &main_bin);

    if let Some(exts) = cfg.get("ipa_extensions").and_then(|v| v.as_array()) {
        for ext in exts {
            let ename = ext["name"].as_str().unwrap_or("Widget");
            let eplist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>{bundle_id}.{ename}</string>
  <key>CFBundleExecutable</key><string>{ename}</string>
  <key>CFBundleShortVersionString</key><string>{short_ver}</string>
  <key>CFBundleVersion</key><string>{build_ver}</string>
</dict></plist>"#
            );
            ipa_w.add_stored(
                format!("Payload/{app_name}.app/PlugIns/{ename}.appex/Info.plist"),
                eplist.as_bytes(),
            );
            if let Some(eslices) = ext.get("slices").and_then(|v| v.as_array()) {
                let ebin = build_macho_from_slice_list(eslices, MachoFileType::Execute)?;
                ipa_w.add_stored(
                    format!("Payload/{app_name}.app/PlugIns/{ename}.appex/{ename}"),
                    &ebin,
                );
            }
        }
    }

    let mut dsym_w = ZipWriter::new();
    if let Some(dsyms) = cfg.get("dsym_binaries").and_then(|v| v.as_array()) {
        for d in dsyms {
            let bname = d["name"].as_str().unwrap_or(app_name);
            let bundle_dir = d["bundle_dir"]
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| format!("{bname}.app.dSYM"));
            let dslices = d["slices"].as_array().ok_or("dsym missing slices")?;
            let dbin = build_macho_from_slice_list(dslices, MachoFileType::Dsym)?;
            dsym_w.add_stored(
                format!("{bundle_dir}/Contents/Resources/DWARF/{bname}"),
                &dbin,
            );
            let dplist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.apple.xcode.dsym.{bundle_id}</string>
  <key>CFBundleShortVersionString</key><string>{short_ver}</string>
  <key>CFBundleVersion</key><string>{build_ver}</string>
</dict></plist>"#
            );
            dsym_w.add_stored(
                format!("{bundle_dir}/Contents/Info.plist"),
                dplist.as_bytes(),
            );
        }
    }

    Ok((ipa_w.finish(), dsym_w.finish()))
}

fn eval_macho_dsym_verify(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mode = fixture
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("dsym_verify");

    if mode == "macho_only" {
        let slices = fixture["slices"].as_array().ok_or("missing slices")?;
        let bin = build_macho_from_slice_list(slices, MachoFileType::Execute)?;
        let parsed = parse_macho_bytes(&bin)?;
        let mut ok = true;
        if let Some(exp_kind) = fixture.get("expected_kind").and_then(|v| v.as_str()) {
            let got = match parsed.kind {
                MachoKind::Thin => "thin",
                MachoKind::Fat => "fat",
            };
            ok &= got == exp_kind;
        }
        if let Some(exp_uuids) = fixture.get("expected_uuids").and_then(|v| v.as_object()) {
            let map = parsed.uuids_by_arch();
            for (arch, u) in exp_uuids {
                ok &= map.get(arch).map(String::as_str) == u.as_str();
            }
        }
        if let Some(exp_plat) = fixture.get("expected_platform").and_then(|v| v.as_str()) {
            ok &= parsed.slices.iter().any(|s| {
                s.build_version
                    .as_ref()
                    .is_some_and(|bv| bv.platform == exp_plat)
            });
        }
        if let Some(exp_minos) = fixture.get("expected_minos").and_then(|v| v.as_str()) {
            ok &= parsed.slices.iter().any(|s| {
                s.build_version
                    .as_ref()
                    .is_some_and(|bv| bv.minos == exp_minos)
            });
        }
        if let Some(exp_enc) = fixture.get("expected_encrypted").and_then(|v| v.as_bool()) {
            ok &= parsed.slices.iter().any(|s| {
                s.encryption
                    .as_ref()
                    .is_some_and(|e| e.is_encrypted == exp_enc)
            });
        }
        if let Some(exp_sig) = fixture
            .get("expected_has_code_sig")
            .and_then(|v| v.as_bool())
        {
            ok &= parsed
                .slices
                .iter()
                .all(|s| s.has_code_signature == exp_sig);
        }
        return Ok((
            ok,
            format!(
                "kind={:?} slices={} uuids={}",
                parsed.kind,
                parsed.slices.len(),
                parsed.uuids_by_arch().len()
            ),
        ));
    }

    if mode == "adversarial" {
        let mut rejected = 0usize;
        let bad_bins: Vec<Vec<u8>> = vec![
            vec![0x00, 0x01, 0x02],
            vec![
                0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            // Truncated LC_UUID command (sizeofcmds = 24, ncmds = 1, only 12 bytes follow)
            {
                let mut v = Vec::new();
                v.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
                v.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
                v.extend_from_slice(&0u32.to_le_bytes());
                v.extend_from_slice(&2u32.to_le_bytes());
                v.extend_from_slice(&1u32.to_le_bytes());
                v.extend_from_slice(&24u32.to_le_bytes());
                v.extend_from_slice(&0u32.to_le_bytes());
                v.extend_from_slice(&0u32.to_le_bytes());
                v.extend_from_slice(&[0u8; 12]);
                v
            },
            // FAT with nfat = 99 (> MAX_FAT_SLICES)
            {
                let mut v = Vec::new();
                v.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
                v.extend_from_slice(&99u32.to_be_bytes());
                v
            },
            // Load command cmdsize = 4 (< 8)
            {
                let mut v = Vec::new();
                v.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
                v.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
                v.extend_from_slice(&0u32.to_le_bytes());
                v.extend_from_slice(&2u32.to_le_bytes());
                v.extend_from_slice(&1u32.to_le_bytes());
                v.extend_from_slice(&16u32.to_le_bytes());
                v.extend_from_slice(&0u32.to_le_bytes());
                v.extend_from_slice(&0u32.to_le_bytes());
                v.extend_from_slice(&0x1bu32.to_le_bytes());
                v.extend_from_slice(&4u32.to_le_bytes());
                v.extend_from_slice(&[0u8; 8]);
                v
            },
        ];
        for b in &bad_bins {
            if parse_macho_bytes(b).is_err() {
                rejected += 1;
            }
        }
        let ok = rejected == bad_bins.len();
        return Ok((
            ok,
            format!("malformed_macho_rejected={rejected}/{}", bad_bins.len()),
        ));
    }

    let cfg = fixture.as_object().ok_or("fixture not object")?;
    let (ipa_bytes, dsym_bytes) = build_synthetic_ipa_and_dsym_from_json(cfg)?;
    let rep = verify_ipa_dsym_match_bytes(&ipa_bytes, &dsym_bytes, ZipLimits::default())?;

    let mut ok = true;
    if let Some(v) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        ok &= rep.valid == v;
    }
    if let Some(v) = fixture.get("expected_ready").and_then(|v| v.as_bool()) {
        ok &= rep.ready_for_symbol_upload == v;
    }
    if let Some(v) = fixture
        .get("expected_matched_slices")
        .and_then(|v| v.as_u64())
    {
        ok &= rep.matched_slices == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_total_slices")
        .and_then(|v| v.as_u64())
    {
        ok &= rep.total_slices_checked == v as usize;
    }
    if let Some(codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        for c in codes.iter().filter_map(|x| x.as_str()) {
            ok &= rep.errors.iter().any(|e| e.code == c);
        }
    }
    if let Some(codes) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        for c in codes.iter().filter_map(|x| x.as_str()) {
            ok &= rep.warnings.iter().any(|w| w.code == c);
        }
    }
    if let Some(st) = fixture.get("expected_main_status").and_then(|v| v.as_str()) {
        let got = rep.matches.first().map(|m| match m.status {
            DsymMatchStatus::Matched => "matched",
            DsymMatchStatus::UuidMismatch => "uuid_mismatch",
            DsymMatchStatus::MissingArch => "missing_arch",
            DsymMatchStatus::MissingDsym => "missing_dsym",
            DsymMatchStatus::MissingIpaUuid => "missing_ipa_uuid",
        });
        ok &= got == Some(st);
    }

    Ok((
        ok,
        format!(
            "valid={} ready={} slices={}/{} errs={} warns={}",
            rep.valid,
            rep.ready_for_symbol_upload,
            rep.matched_slices,
            rep.total_slices_checked,
            rep.errors.len(),
            rep.warnings.len()
        ),
    ))
}

type StoreSyncFixtureInputs = (
    BTreeMap<String, String>,
    Vec<LocalScreenshotAsset>,
    Vec<RemoteLocaleState>,
    Vec<RemoteScreenshotAsset>,
    StoreDiffOptions,
);

fn parse_store_sync_fixture_inputs(fixture: &serde_json::Value) -> StoreSyncFixtureInputs {
    let mut local_files = BTreeMap::new();
    if let Some(obj) = fixture.get("local_metadata").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                local_files.insert(k.clone(), s.to_string());
            }
        }
    }
    let mut local_shots = Vec::new();
    if let Some(arr) = fixture.get("local_screenshots").and_then(|v| v.as_array()) {
        for s in arr {
            let locale = s["locale"].as_str().unwrap_or("en-US");
            let dtype = s["display_type"].as_str().unwrap_or("APP_IPHONE_67");
            let fname = s["file_name"].as_str().unwrap_or("01.png");
            let tag = s["content_tag"].as_str().unwrap_or("v1");
            let mut png = build_minimal_png(1290, 2796, 2, false);
            png.extend_from_slice(tag.as_bytes());
            local_shots.push(LocalScreenshotAsset::from_bytes(locale, dtype, fname, png));
        }
    }
    let mut remote_locs = Vec::new();
    if let Some(arr) = fixture.get("remote_locales").and_then(|v| v.as_array()) {
        for r in arr {
            let mut fields = BTreeMap::new();
            if let Some(fobj) = r.get("fields").and_then(|v| v.as_object()) {
                for (k, v) in fobj {
                    if let Some(s) = v.as_str() {
                        fields.insert(k.clone(), s.to_string());
                    }
                }
            }
            remote_locs.push(RemoteLocaleState {
                remote_id: r
                    .get("remote_id")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                locale: r["locale"].as_str().unwrap_or("en-US").to_string(),
                fields,
            });
        }
    }
    let mut remote_shots = Vec::new();
    if let Some(arr) = fixture.get("remote_screenshots").and_then(|v| v.as_array()) {
        for r in arr {
            let locale = r["locale"].as_str().unwrap_or("en-US");
            let dtype = r["display_type"].as_str().unwrap_or("APP_IPHONE_67");
            let fname = r["file_name"].as_str().unwrap_or("01.png");
            let tag = r["content_tag"].as_str().unwrap_or("v1");
            let mut png = build_minimal_png(1290, 2796, 2, false);
            png.extend_from_slice(tag.as_bytes());
            let tmp = LocalScreenshotAsset::from_bytes(locale, dtype, fname, png);
            remote_shots.push(RemoteScreenshotAsset {
                id: r["id"].as_str().unwrap_or("rem-1").to_string(),
                locale: locale.to_string(),
                display_type: dtype.to_string(),
                file_name: fname.to_string(),
                sha256: tmp.sha256,
                byte_size: tmp.byte_size,
            });
        }
    }
    let opts = StoreDiffOptions {
        delete_stale_screenshots: fixture
            .get("delete_stale_screenshots")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        only_locales: fixture
            .get("only_locales")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
    };
    (local_files, local_shots, remote_locs, remote_shots, opts)
}

fn eval_store_diff_plan(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let platform = fixture["platform"].as_str().unwrap_or("ios");
    let (local_files, local_shots, remote_locs, remote_shots, opts) =
        parse_store_sync_fixture_inputs(fixture);

    let (p1, p2) = if platform == "android" {
        let meta = parse_android_metadata_map(&local_files);
        (
            plan_supply_diff(&meta, &local_shots, &remote_locs, &remote_shots, &opts),
            plan_supply_diff(&meta, &local_shots, &remote_locs, &remote_shots, &opts),
        )
    } else {
        let meta = parse_ios_metadata_map(&local_files);
        (
            plan_deliver_diff(&meta, &local_shots, &remote_locs, &remote_shots, &opts),
            plan_deliver_diff(&meta, &local_shots, &remote_locs, &remote_shots, &opts),
        )
    };

    let mut ok = p1 == p2;
    if let Some(v) = fixture
        .get("expected_locales_created")
        .and_then(|v| v.as_u64())
    {
        ok &= p1.locales_created == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_locales_updated")
        .and_then(|v| v.as_u64())
    {
        ok &= p1.locales_updated == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_locales_unchanged")
        .and_then(|v| v.as_u64())
    {
        ok &= p1.locales_unchanged == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_screenshots_uploaded")
        .and_then(|v| v.as_u64())
    {
        ok &= p1.screenshots_uploaded == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_screenshots_skipped")
        .and_then(|v| v.as_u64())
    {
        ok &= p1.screenshots_skipped == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_screenshots_deleted")
        .and_then(|v| v.as_u64())
    {
        ok &= p1.screenshots_deleted == v as usize;
    }
    if fixture
        .get("expected_bytes_saved_positive")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        ok &= p1.bytes_saved_by_diff > 0;
    }

    Ok((
        ok,
        format!(
            "plat={platform} loc=+{}/~{}/={} shots=+{}/={} /-{} saved={}B",
            p1.locales_created,
            p1.locales_updated,
            p1.locales_unchanged,
            p1.screenshots_uploaded,
            p1.screenshots_skipped,
            p1.screenshots_deleted,
            p1.bytes_saved_by_diff
        ),
    ))
}

fn eval_store_diff_sync_http(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let platform = fixture["platform"].as_str().unwrap_or("ios");
    let (local_files, local_shots, remote_locs, remote_shots, opts) =
        parse_store_sync_fixture_inputs(fixture);

    let faults: Vec<TransientFault> = fixture
        .get("transient_faults")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .map(|f| TransientFault {
                    method: f["method"].as_str().unwrap_or("POST").to_string(),
                    path_contains: f["path_contains"].as_str().unwrap_or("").to_string(),
                    status_code: f["status_code"].as_u64().unwrap_or(429) as u16,
                    retry_after: Some("0".to_string()),
                    remaining: f["count"].as_u64().unwrap_or(1) as usize,
                })
                .collect()
        })
        .unwrap_or_default();

    let retry_policy = RetryPolicy {
        max_retries: 3,
        base_backoff_ms: 1,
        max_backoff_ms: 5,
        ..RetryPolicy::default()
    };

    let mock_cfg = StoreSyncMockConfig {
        seeded_locales: remote_locs,
        seeded_screenshots: remote_shots,
        transient_faults: faults,
    };

    let (res, recorded) = if platform == "android" {
        let server = start_stateful_supply_sync_mock(mock_cfg)?;
        let client = GooglePlayClient::new(server.base_url(), "ya29.parity");
        let meta = parse_android_metadata_map(&local_files);
        let r = execute_supply_incremental_sync(
            &client,
            &SupplyIncrementalSyncParams {
                package_name: fixture
                    .get("package_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("com.example.app")
                    .to_string(),
                metadata: meta,
                screenshots: local_shots,
                options: opts,
                retry_policy,
            },
        )?;
        let recs = server.finish();
        (r, recs)
    } else {
        let server = start_stateful_deliver_sync_mock(mock_cfg)?;
        let client = AppStoreConnectClient::new(server.base_url(), "eyJ.parity");
        let meta = parse_ios_metadata_map(&local_files);
        let r = execute_deliver_incremental_sync(
            &client,
            &DeliverIncrementalSyncParams {
                app_store_version_id: "ver-1".to_string(),
                metadata: meta,
                screenshots: local_shots,
                options: opts,
                retry_policy,
            },
        )?;
        let recs = server.finish();
        (r, recs)
    };

    let mut ok = true;
    if let Some(v) = fixture.get("expected_committed").and_then(|v| v.as_bool()) {
        ok &= res.committed == v;
    }
    if let Some(v) = fixture.get("expected_mutations").and_then(|v| v.as_u64()) {
        ok &= res.mutation_requests_sent == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_uploaded_count")
        .and_then(|v| v.as_u64())
    {
        ok &= res.uploaded_asset_ids.len() == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_deleted_count")
        .and_then(|v| v.as_u64())
    {
        ok &= res.deleted_asset_ids.len() == v as usize;
    }
    if let Some(v) = fixture
        .get("expected_skipped_screenshots")
        .and_then(|v| v.as_u64())
    {
        ok &= res.plan.screenshots_skipped == v as usize;
    }
    if let Some(v) = fixture.get("expected_min_retries").and_then(|v| v.as_u64()) {
        ok &= res.total_retries >= v as usize;
    }

    Ok((
        ok,
        format!(
            "plat={platform} muts={} up={} skip={} del={} retries={} http={}",
            res.mutation_requests_sent,
            res.uploaded_asset_ids.len(),
            res.plan.screenshots_skipped,
            res.deleted_asset_ids.len(),
            res.total_retries,
            recorded.len()
        ),
    ))
}

fn eval_semver_changelog(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let cases = fixture["cases"].as_array().ok_or("missing cases")?;
    let mut ok = true;
    let mut passed_sub = 0usize;

    for c in cases {
        let cur = c["current_version"].as_str().unwrap_or("1.0.0");
        let commits: Vec<GitCommit> = c["commits"]
            .as_array()
            .map(|a| {
                a.iter()
                    .enumerate()
                    .map(|(i, x)| GitCommit {
                        hash: format!("{:040x}", i + 1),
                        short_hash: x
                            .get("short_hash")
                            .and_then(|v| v.as_str())
                            .unwrap_or("abc1234")
                            .to_string(),
                        author: x
                            .get("author")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Dev")
                            .to_string(),
                        date: "2026-12-10".to_string(),
                        subject: x["subject"].as_str().unwrap_or("").to_string(),
                        body: x
                            .get("body")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        is_merge: x.get("is_merge").and_then(|v| v.as_bool()).unwrap_or(false),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let opts = SemVerCalculationOptions {
            pre_1_0_breaking_is_minor: c
                .get("pre_1_0_breaking_is_minor")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            prerelease_tag: c
                .get("prerelease_tag")
                .and_then(|v| v.as_str())
                .map(String::from),
            exclude_merges: true,
            force_patch: c
                .get("force_patch")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        };
        let calc = calculate_next_semver(cur, &commits, &opts)?;
        let mut sub_ok = true;
        if let Some(exp) = c.get("expected_next").and_then(|v| v.as_str()) {
            sub_ok &= calc.next_version == exp;
        }
        if let Some(exp) = c.get("expected_bump").and_then(|v| v.as_str()) {
            let got = serde_json::to_value(calc.bump_level)?;
            sub_ok &= got.as_str() == Some(exp);
        }
        if let Some(needles) = c
            .get("expected_changelog_contains")
            .and_then(|v| v.as_array())
        {
            let md1 = generate_grouped_changelog(
                &calc.parsed_commits,
                &GroupedChangelogOptions {
                    version_tag: format!("v{}", calc.next_version),
                    previous_tag: Some(format!("v{cur}")),
                    release_date: Some("2026-12-10".to_string()),
                    repo_url: Some("https://github.com/acme/mobile".to_string()),
                    include_misc_sections: false,
                    include_authors: c
                        .get("include_authors")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                },
            );
            let md2 = generate_grouped_changelog(
                &calc.parsed_commits,
                &GroupedChangelogOptions {
                    version_tag: format!("v{}", calc.next_version),
                    previous_tag: Some(format!("v{cur}")),
                    release_date: Some("2026-12-10".to_string()),
                    repo_url: Some("https://github.com/acme/mobile".to_string()),
                    include_misc_sections: false,
                    include_authors: c
                        .get("include_authors")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                },
            );
            sub_ok &= md1 == md2;
            for n in needles.iter().filter_map(|v| v.as_str()) {
                sub_ok &= md1.contains(n);
            }
        }
        if sub_ok {
            passed_sub += 1;
        }
        ok &= sub_ok;
    }

    Ok((ok, format!("semver_cases={passed_sub}/{}", cases.len())))
}

fn eval_release_publish_http(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let provider = fixture["provider"].as_str().unwrap_or("github");
    let token = fixture
        .get("token")
        .and_then(|v| v.as_str())
        .unwrap_or("tok_test_release_secret");
    let existing_tags: Vec<(u64, String)> = fixture
        .get("existing_tags")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .map(|x| {
                    (
                        x["id"].as_u64().unwrap_or(50),
                        x["tag"].as_str().unwrap_or("v1.0.0").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let faults: Vec<TransientFault> = fixture
        .get("transient_faults")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .map(|f| TransientFault {
                    method: f["method"].as_str().unwrap_or("POST").to_string(),
                    path_contains: f["path_contains"].as_str().unwrap_or("").to_string(),
                    status_code: f["status_code"].as_u64().unwrap_or(503) as u16,
                    retry_after: Some("0".to_string()),
                    remaining: f["count"].as_u64().unwrap_or(1) as usize,
                })
                .collect()
        })
        .unwrap_or_default();
    let retry_policy = RetryPolicy {
        max_retries: 3,
        base_backoff_ms: 1,
        max_backoff_ms: 5,
        ..RetryPolicy::default()
    };

    if provider == "gitlab" {
        let server = start_stateful_gitlab_release_mock(ReleaseMockConfig {
            existing_tags,
            transient_faults: faults,
        })?;
        let links: Vec<GitLabAssetLink> = fixture
            .get("asset_links")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .map(|l| GitLabAssetLink {
                        name: l["name"].as_str().unwrap_or("app.aab").to_string(),
                        url: l["url"]
                            .as_str()
                            .unwrap_or("https://example.com/app.aab")
                            .to_string(),
                        link_type: l
                            .get("link_type")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                        direct_asset_path: l
                            .get("direct_asset_path")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let params = GitLabReleaseParams {
            project: fixture["project"]
                .as_str()
                .unwrap_or("acme/app")
                .to_string(),
            name: fixture["name"].as_str().unwrap_or("v1.0.0").to_string(),
            tag_name: fixture["tag_name"].as_str().unwrap_or("v1.0.0").to_string(),
            ref_name: fixture
                .get("ref_name")
                .and_then(|v| v.as_str())
                .map(String::from),
            description: fixture["body"].as_str().unwrap_or("notes").to_string(),
            milestones: fixture
                .get("milestones")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            asset_links: links,
        };
        let payload = build_gitlab_release_payload(&params, None);
        let res = publish_gitlab_release(&server.base_url(), token, &params, &retry_policy)?;
        let recs = server.finish();
        let mut ok = payload["tag_name"] == params.tag_name
            && res.tag_name == params.tag_name
            && !recs.iter().any(|r| r.body.contains(token));
        if let Some(v) = fixture.get("expected_asset_links").and_then(|v| v.as_u64()) {
            ok &= res.asset_links_count == v as usize;
        }
        if let Some(v) = fixture.get("expected_min_retries").and_then(|v| v.as_u64()) {
            ok &= res.total_retries >= v as usize;
        }
        if let Some(needle) = fixture
            .get("expected_url_contains")
            .and_then(|v| v.as_str())
        {
            ok &= res.web_url.contains(needle);
        }
        return Ok((
            ok,
            format!(
                "gitlab tag={} links={} retries={}",
                res.tag_name, res.asset_links_count, res.total_retries
            ),
        ));
    }

    let server = start_stateful_github_release_mock(ReleaseMockConfig {
        existing_tags,
        transient_faults: faults,
    })?;
    let params = GitHubReleaseParams {
        owner: fixture["owner"].as_str().unwrap_or("acme").to_string(),
        repo: fixture["repo"].as_str().unwrap_or("app").to_string(),
        tag_name: fixture["tag_name"].as_str().unwrap_or("v1.0.0").to_string(),
        target_commitish: Some("main".to_string()),
        name: fixture["name"].as_str().unwrap_or("v1.0.0").to_string(),
        body: fixture["body"].as_str().unwrap_or("notes").to_string(),
        draft: fixture
            .get("draft")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        prerelease: fixture
            .get("prerelease")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        generate_release_notes: false,
        upsert: fixture
            .get("upsert")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    let assets: Vec<ReleaseAsset> = fixture
        .get("assets")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .map(|x| {
                    ReleaseAsset::from_bytes(
                        x["name"].as_str().unwrap_or("app.bin"),
                        x["content_type"]
                            .as_str()
                            .unwrap_or("application/octet-stream"),
                        x["content"].as_str().unwrap_or("BIN").as_bytes().to_vec(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let payload = build_github_release_payload(&params, None);
    let res = publish_github_release(&server.base_url(), token, &params, &assets, &retry_policy)?;
    let recs = server.finish();

    let mut ok = payload["tag_name"] == params.tag_name
        && res.tag_name == params.tag_name
        && !recs.iter().any(|r| r.body.contains(token));
    if let Some(v) = fixture
        .get("expected_updated_existing")
        .and_then(|v| v.as_bool())
    {
        ok &= res.updated_existing == v;
    }
    if let Some(v) = fixture
        .get("expected_assets_count")
        .and_then(|v| v.as_u64())
    {
        ok &= res.uploaded_assets.len() == v as usize;
    }
    if let Some(v) = fixture.get("expected_min_retries").and_then(|v| v.as_u64()) {
        ok &= res.total_retries >= v as usize;
    }

    Ok((
        ok,
        format!(
            "github id={} upsert={} assets={} retries={}",
            res.release_id,
            res.updated_existing,
            res.uploaded_assets.len(),
            res.total_retries
        ),
    ))
}

fn eval_e2e_release_pipeline(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut ok = true;
    let mut stages = Vec::new();
    let retry_policy = RetryPolicy {
        max_retries: 2,
        base_backoff_ms: 1,
        max_backoff_ms: 5,
        ..RetryPolicy::default()
    };

    // 1. Optional iOS IPA + dSYM verification
    let mut ios_version: Option<String> = None;
    let mut ipa_bytes_opt: Option<Vec<u8>> = None;
    if let Some(ios_cfg) = fixture.get("ios_ipa_dsym").and_then(|v| v.as_object()) {
        let (ipa_bytes, dsym_bytes) = build_synthetic_ipa_and_dsym_from_json(ios_cfg)?;
        let ipa_insp = inspect_ipa_bytes(&ipa_bytes, ZipLimits::default())?;
        ios_version = ipa_insp.short_version.clone();
        let dsym_rep = verify_ipa_dsym_match_bytes(&ipa_bytes, &dsym_bytes, ZipLimits::default())?;
        ok &= dsym_rep.valid && dsym_rep.ready_for_symbol_upload;
        ipa_bytes_opt = Some(ipa_bytes);
        stages.push(format!(
            "ipa+dsym({}/{})",
            dsym_rep.matched_slices, dsym_rep.total_slices_checked
        ));
    }

    // 2. Optional Android AAB protobuf inspection & preflight
    let mut android_version: Option<String> = None;
    if let Some(aab_cfg) = fixture.get("android_aab").and_then(|v| v.as_object()) {
        let aab_bytes = build_synthetic_aab_proto_from_json(aab_cfg);
        let rep = inspect_aab_protobuf_bytes(&aab_bytes, ZipLimits::default())?;
        android_version = rep.manifest.version_name.clone();
        let pf = validate_aab_release(&rep, 34);
        ok &= pf.valid;
        stages.push(format!(
            "aab_pb(vc={})",
            rep.manifest.version_code.unwrap_or(0)
        ));
    }

    // Cross-platform version parity check if requested
    if fixture
        .get("require_version_parity")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        ok &= ios_version.is_some() && ios_version == android_version;
    }

    // 3. Optional live HTTP deliver diff sync
    if let Some(del_cfg) = fixture.get("deliver_sync") {
        let (local_files, local_shots, remote_locs, remote_shots, opts) =
            parse_store_sync_fixture_inputs(del_cfg);
        let server = start_stateful_deliver_sync_mock(StoreSyncMockConfig {
            seeded_locales: remote_locs,
            seeded_screenshots: remote_shots,
            transient_faults: Vec::new(),
        })?;
        let client = AppStoreConnectClient::new(server.base_url(), "eyJ.e2e");
        let meta = parse_ios_metadata_map(&local_files);
        let res = execute_deliver_incremental_sync(
            &client,
            &DeliverIncrementalSyncParams {
                app_store_version_id: "ver-e2e".to_string(),
                metadata: meta,
                screenshots: local_shots,
                options: opts,
                retry_policy: retry_policy.clone(),
            },
        )?;
        let _ = server.finish();
        ok &= res.committed && res.plan.screenshots_skipped >= 1;
        stages.push(format!(
            "deliver(up={},skip={})",
            res.uploaded_asset_ids.len(),
            res.plan.screenshots_skipped
        ));
    }

    // 4. Optional live HTTP supply diff sync
    if let Some(sup_cfg) = fixture.get("supply_sync") {
        let (local_files, local_shots, remote_locs, remote_shots, opts) =
            parse_store_sync_fixture_inputs(sup_cfg);
        let server = start_stateful_supply_sync_mock(StoreSyncMockConfig {
            seeded_locales: remote_locs,
            seeded_screenshots: remote_shots,
            transient_faults: Vec::new(),
        })?;
        let client = GooglePlayClient::new(server.base_url(), "ya29.e2e");
        let meta = parse_android_metadata_map(&local_files);
        let res = execute_supply_incremental_sync(
            &client,
            &SupplyIncrementalSyncParams {
                package_name: "com.example.e2e".to_string(),
                metadata: meta,
                screenshots: local_shots,
                options: opts,
                retry_policy: retry_policy.clone(),
            },
        )?;
        let _ = server.finish();
        ok &= res.committed && res.plan.screenshots_skipped >= 1;
        stages.push(format!(
            "supply(up={},skip={})",
            res.uploaded_asset_ids.len(),
            res.plan.screenshots_skipped
        ));
    }

    // 5. SemVer calculation + grouped changelog + GitHub/GitLab release publish
    let cur_ver = fixture["current_version"].as_str().unwrap_or("1.0.0");
    let commits: Vec<GitCommit> = fixture["commits"]
        .as_array()
        .map(|a| {
            a.iter()
                .enumerate()
                .map(|(i, s)| GitCommit {
                    hash: format!("{:040x}", i + 1),
                    short_hash: format!("c0ffee{i}"),
                    author: "ReleaseBot".to_string(),
                    date: "2026-12-10".to_string(),
                    subject: s.as_str().unwrap_or("").to_string(),
                    body: String::new(),
                    is_merge: false,
                })
                .collect()
        })
        .unwrap_or_default();
    let calc = calculate_next_semver(cur_ver, &commits, &SemVerCalculationOptions::default())?;
    if let Some(exp_ver) = fixture
        .get("expected_next_version")
        .and_then(|v| v.as_str())
    {
        ok &= calc.next_version == exp_ver;
    }
    let tag = format!("v{}", calc.next_version);
    let changelog = generate_grouped_changelog(
        &calc.parsed_commits,
        &GroupedChangelogOptions {
            version_tag: tag.clone(),
            previous_tag: Some(format!("v{cur_ver}")),
            release_date: Some("2026-12-10".to_string()),
            repo_url: Some("https://github.com/acme/mobile".to_string()),
            include_misc_sections: false,
            include_authors: false,
        },
    );

    match fixture.get("release_provider").and_then(|v| v.as_str()) {
        Some("github") => {
            let server = start_stateful_github_release_mock(ReleaseMockConfig::default())?;
            let assets = match ipa_bytes_opt {
                Some(b) => vec![ReleaseAsset::from_bytes(
                    "App.ipa",
                    "application/octet-stream",
                    b,
                )],
                None => Vec::new(),
            };
            let rel = publish_github_release(
                &server.base_url(),
                "tok_e2e_gh",
                &GitHubReleaseParams {
                    owner: "acme".to_string(),
                    repo: "mobile".to_string(),
                    tag_name: tag.clone(),
                    target_commitish: Some("main".to_string()),
                    name: format!("Release {tag}"),
                    body: changelog,
                    draft: false,
                    prerelease: false,
                    generate_release_notes: false,
                    upsert: true,
                },
                &assets,
                &retry_policy,
            )?;
            let _ = server.finish();
            ok &= rel.tag_name == tag;
            stages.push(format!(
                "gh_release({tag},assets={})",
                rel.uploaded_assets.len()
            ));
        }
        Some("gitlab") => {
            let server = start_stateful_gitlab_release_mock(ReleaseMockConfig::default())?;
            let rel = publish_gitlab_release(
                &server.base_url(),
                "glpat_e2e_token",
                &GitLabReleaseParams {
                    project: "acme/mobile".to_string(),
                    name: format!("Release {tag}"),
                    tag_name: tag.clone(),
                    ref_name: Some("main".to_string()),
                    description: changelog,
                    milestones: Vec::new(),
                    asset_links: vec![GitLabAssetLink {
                        name: "app-release.aab".to_string(),
                        url: "https://artifacts.example.com/app-release.aab".to_string(),
                        link_type: Some("package".to_string()),
                        direct_asset_path: None,
                    }],
                },
                &retry_policy,
            )?;
            let _ = server.finish();
            ok &= rel.tag_name == tag && rel.asset_links_count == 1;
            stages.push(format!("gl_release({tag})"));
        }
        _ => {
            stages.push(format!("semver({tag})"));
        }
    }

    Ok((ok, stages.join(" -> ")))
}

// ===========================================================================
// Pass 9 Parity Evaluators
// ===========================================================================

fn parse_transient_faults(arr: Option<&Vec<serde_json::Value>>) -> Vec<TransientFault> {
    arr.map(|items| {
        items
            .iter()
            .map(|f| TransientFault {
                method: f["method"].as_str().unwrap_or("GET").to_string(),
                path_contains: f["path_contains"].as_str().unwrap_or("").to_string(),
                status_code: f["status_code"].as_u64().unwrap_or(503) as u16,
                retry_after: f
                    .get("retry_after")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                remaining: f["remaining"].as_u64().unwrap_or(1) as usize,
            })
            .collect()
    })
    .unwrap_or_default()
}

fn eval_asc_release_lifecycle(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let scenario = fixture["scenario"].as_str().unwrap_or("phased_lifecycle");
    let retry = RetryPolicy {
        max_retries: 3,
        base_backoff_ms: 1,
        max_backoff_ms: 10,
        honor_retry_after: true,
        retry_statuses: vec![429, 502, 503, 504],
    };

    let faults = parse_transient_faults(fixture.get("transient_faults").and_then(|v| v.as_array()));
    let poll_states: Vec<ReviewSubmissionState> = fixture
        .get("review_poll_states")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str())
                .filter_map(|s| ReviewSubmissionState::parse_asc_str(s).ok())
                .collect()
        })
        .unwrap_or_default();
    let rejection_reasons: Vec<String> = fixture
        .get("rejection_reasons")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let (token, pub_pem) = if fixture
        .get("use_real_es256")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let (priv_pem, pub_pem) = es256_generate_keypair_pem()?;
        let jwt = AppStoreConnectJwtConfig {
            key_id: "KIDPASS9".to_string(),
            issuer_id: "11111111-2222-3333-4444-555555555555".to_string(),
            issued_at: 1_760_000_000,
            ttl_seconds: 600,
            scope: Vec::new(),
        }
        .sign_es256_pem(&priv_pem)?;
        (jwt, Some(pub_pem))
    } else {
        ("asc-pass9-token".to_string(), None)
    };

    let server = start_stateful_asc_release_mock(AscReleaseMockConfig {
        expected_es256_public_key_pem: pub_pem,
        review_poll_states: poll_states,
        rejection_reasons,
        transient_faults: faults,
    })?;

    let (ok, detail) = match scenario {
        "phased_lifecycle" => {
            let pr = asc_create_phased_release(
                &server.base_url(),
                &token,
                "ver-901",
                PhasedReleaseState::Active,
                &retry,
            )?;
            let paused = asc_update_phased_release(
                &server.base_url(),
                &token,
                &pr.id,
                PhasedReleaseState::Paused,
                &retry,
            )?;
            let resumed = asc_update_phased_release(
                &server.base_url(),
                &token,
                &pr.id,
                PhasedReleaseState::Active,
                &retry,
            )?;
            let completed = asc_update_phased_release(
                &server.base_url(),
                &token,
                &pr.id,
                PhasedReleaseState::Complete,
                &retry,
            )?;
            let invalid_err = asc_update_phased_release(
                &server.base_url(),
                &token,
                &pr.id,
                PhasedReleaseState::Paused,
                &retry,
            )
            .is_err();
            let ok = pr.state == PhasedReleaseState::Active
                && paused.state == PhasedReleaseState::Paused
                && paused.total_pause_duration == 1
                && resumed.state == PhasedReleaseState::Active
                && completed.state == PhasedReleaseState::Complete
                && completed.current_day_number == 7
                && invalid_err;
            (
                ok,
                format!("phased(ACTIVE->PAUSED->ACTIVE->COMPLETE,invalid_pause_409={invalid_err})"),
            )
        }
        "phased_delete_retry" => {
            let pr = asc_create_phased_release(
                &server.base_url(),
                &token,
                "ver-902",
                PhasedReleaseState::Active,
                &retry,
            )?;
            let paused = asc_update_phased_release(
                &server.base_url(),
                &token,
                &pr.id,
                PhasedReleaseState::Paused,
                &retry,
            )?;
            let del_retries =
                asc_delete_phased_release(&server.base_url(), &token, &pr.id, &retry)?;
            let post_del_404 = asc_update_phased_release(
                &server.base_url(),
                &token,
                &pr.id,
                PhasedReleaseState::Complete,
                &retry,
            )
            .is_err();
            let ok = paused.retries >= 1 && post_del_404;
            (
                ok,
                format!(
                    "phased_delete(patch_retries={},del_retries={},post_del_404={post_del_404})",
                    paused.retries, del_retries
                ),
            )
        }
        "age_rating" => {
            let valid_spec: AgeRatingDeclarationSpec =
                serde_json::from_value(fixture["valid_spec"].clone())?;
            let invalid_spec: AgeRatingDeclarationSpec =
                serde_json::from_value(fixture["invalid_spec"].clone())?;
            let expected_tier = fixture["expected_tier"].as_str().unwrap_or("12+");
            let invalid_rep = validate_age_rating_declaration(&invalid_spec);
            let patched = asc_patch_age_rating_declaration(
                &server.base_url(),
                &token,
                "age-decl-1",
                &valid_spec,
                &retry,
            )?;
            let ok = !invalid_rep.valid && patched.computed_age_tier == expected_tier;
            (
                ok,
                format!(
                    "age_rating(tier={},invalid_caught={})",
                    patched.computed_age_tier, !invalid_rep.valid
                ),
            )
        }
        "encryption_attach" => {
            let spec: AppEncryptionDeclarationSpec =
                serde_json::from_value(fixture["encryption_spec"].clone())?;
            let build_id = fixture["build_id"].as_str().unwrap_or("build-900");
            let res = asc_create_and_attach_encryption_declaration(
                &server.base_url(),
                &token,
                &spec,
                Some(build_id),
                &retry,
            )?;
            let ok = !res.declaration_id.is_empty()
                && res.attached_build_id.as_deref() == Some(build_id)
                && res.code_value.is_some();
            (
                ok,
                format!(
                    "encryption(id={},state={},build={})",
                    res.declaration_id, res.state, build_id
                ),
            )
        }
        "review_poll_complete" | "review_poll_rejected" => {
            let res = asc_submit_and_poll_review(
                &server.base_url(),
                &token,
                &AscReviewSubmissionParams {
                    app_id: "app-900".to_string(),
                    app_store_version_id: "ver-900".to_string(),
                    platform: "IOS".to_string(),
                    poll_until_terminal: true,
                    max_polls: 10,
                },
                &retry,
            )?;
            let expected_final = ReviewSubmissionState::parse_asc_str(
                fixture["expected_final_state"]
                    .as_str()
                    .unwrap_or("COMPLETE"),
            )?;
            let exp_issues = fixture
                .get("expected_issue_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let ok = res.final_state == expected_final
                && res.unresolved_issues.len() == exp_issues
                && res.state_history.len() >= 3;
            (
                ok,
                format!(
                    "review(final={},polls={},issues={},history={})",
                    res.final_state.as_asc_str(),
                    res.poll_count,
                    res.unresolved_issues.len(),
                    res.state_history.len()
                ),
            )
        }
        "review_cancel_retry" => {
            let res = asc_submit_and_poll_review(
                &server.base_url(),
                &token,
                &AscReviewSubmissionParams {
                    app_id: "app-905".to_string(),
                    app_store_version_id: "ver-905".to_string(),
                    platform: "IOS".to_string(),
                    poll_until_terminal: false,
                    max_polls: 4,
                },
                &retry,
            )?;
            let (canceled_state, cancel_retries) = asc_cancel_review_submission(
                &server.base_url(),
                &token,
                &res.submission_id,
                &retry,
            )?;
            let ok = res.final_state == ReviewSubmissionState::WaitingForReview
                && canceled_state == ReviewSubmissionState::Canceled
                && (res.retries + cancel_retries) >= 1;
            (
                ok,
                format!(
                    "review_cancel(state={},retries={})",
                    canceled_state.as_asc_str(),
                    res.retries + cancel_retries
                ),
            )
        }
        "gate_blocked_zero_mutations" => {
            let policy: ReleaseGatePolicy = serde_json::from_value(fixture["policy"].clone())?;
            let metrics: ReleaseGateMetrics = serde_json::from_value(fixture["metrics"].clone())?;
            let res = execute_ios_governed_release(
                &server.base_url(),
                &token,
                &IosGovernedReleaseParams {
                    app_id: "app-906".to_string(),
                    app_store_version_id: "ver-906".to_string(),
                    build_id: Some("build-906".to_string()),
                    platform: "IOS".to_string(),
                    phased_release_initial_state: Some(PhasedReleaseState::Active),
                    age_rating_declaration_id: None,
                    age_rating: None,
                    encryption: None,
                    submit_for_review: true,
                    poll_until_terminal: true,
                    max_polls: 5,
                    release_gate_policy: Some(policy),
                    release_gate_metrics: Some(metrics),
                },
                &retry,
            )?;
            let reqs = server.finish();
            let min_reasons = fixture
                .get("min_blocking_reasons")
                .and_then(|v| v.as_u64())
                .unwrap_or(1) as usize;
            let reasons = res
                .gate_report
                .as_ref()
                .map(|g| g.blocking_reasons.len())
                .unwrap_or(0);
            let ok = res.blocked_by_gate && reqs.is_empty() && reasons >= min_reasons;
            return Ok((
                ok,
                format!(
                    "ios_gate_blocked(reasons={reasons},http_calls={})",
                    reqs.len()
                ),
            ));
        }
        other => return Err(format!("unknown asc_release_lifecycle scenario: {other}").into()),
    };

    let _ = server.finish();
    Ok((ok, detail))
}

fn eval_play_governance_release(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let scenario = fixture["scenario"].as_str().unwrap_or("internal_sharing");
    let retry = RetryPolicy {
        max_retries: 3,
        base_backoff_ms: 1,
        max_backoff_ms: 10,
        honor_retry_after: true,
        retry_statuses: vec![429, 502, 503, 504],
    };

    let faults = parse_transient_faults(fixture.get("transient_faults").and_then(|v| v.as_array()));
    let mut avail_map = BTreeMap::new();
    if let Some(avail_val) = fixture.get("track_availability") {
        let avail: PlayTrackCountryAvailability = serde_json::from_value(avail_val.clone())?;
        avail_map.insert(avail.track.clone(), avail);
    }

    let server = start_stateful_gplay_governance_mock(GplayGovernanceMockConfig {
        expected_rsa_public_key_pem: None,
        track_country_availability: avail_map,
        transient_faults: faults,
    })?;
    let token = "ya29.pass9-gov-token";

    let (ok, detail) = match scenario {
        "internal_sharing_aab" | "internal_sharing_apk_retry" => {
            let kind = if scenario.contains("apk") {
                PlayArtifactKind::Apk
            } else {
                PlayArtifactKind::Bundle
            };
            let bytes = fixture["artifact_payload"]
                .as_str()
                .unwrap_or("synthetic-play-binary")
                .as_bytes()
                .to_vec();
            let expected_sha = hex_encode(&sha256(&bytes));
            let res = play_upload_internal_app_sharing(
                &server.base_url(),
                token,
                &PlayInternalSharingUploadParams {
                    package_name: fixture["package_name"]
                        .as_str()
                        .unwrap_or("com.example.app")
                        .to_string(),
                    artifact_kind: kind,
                    artifact_bytes: bytes,
                },
                &retry,
            )?;
            let min_retries = fixture
                .get("min_retries")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let ok = res
                .download_url
                .starts_with("https://play.google.com/apps/test/")
                && !res.certificate_fingerprint.is_empty()
                && res.sha256 == expected_sha
                && res.retries >= min_retries;
            (
                ok,
                format!(
                    "internal_sharing({:?},bytes={},retries={})",
                    res.artifact_kind, res.byte_size, res.retries
                ),
            )
        }
        "country_matrix_pass" | "country_matrix_reject" => {
            let targeting: PlayCountryTargetingSpec =
                serde_json::from_value(fixture["targeting"].clone())?;
            let expected_valid = fixture["expected_valid"].as_bool().unwrap_or(true);
            let res = execute_android_governed_release(
                &server.base_url(),
                token,
                &AndroidGovernedReleaseParams {
                    package_name: "com.example.app".to_string(),
                    track: fixture["track"]
                        .as_str()
                        .unwrap_or("production")
                        .to_string(),
                    version_code: Some(120),
                    release_name: Some("2.0.0".to_string()),
                    user_fraction: Some(0.2),
                    internal_sharing_artifact: None,
                    country_targeting: Some(targeting),
                    release_gate_policy: None,
                    release_gate_metrics: None,
                },
                &retry,
            )?;
            let cm = res
                .country_matrix
                .as_ref()
                .ok_or("missing country_matrix report")?;
            let mut ok = cm.valid == expected_valid && res.committed == expected_valid;
            if let Some(exp_codes) = fixture
                .get("expected_issue_codes")
                .and_then(|v| v.as_array())
            {
                let actual_codes: Vec<&str> = cm.issues.iter().map(|i| i.code.as_str()).collect();
                for c in exp_codes.iter().filter_map(|v| v.as_str()) {
                    ok &= actual_codes.contains(&c);
                }
            }
            (
                ok,
                format!(
                    "country_matrix(valid={},approved={},issues={},committed={})",
                    cm.valid,
                    cm.approved_countries.len(),
                    cm.issues.len(),
                    res.committed
                ),
            )
        }
        "gate_blocked" | "gate_passed_rollout" => {
            let policy: ReleaseGatePolicy = serde_json::from_value(fixture["policy"].clone())?;
            let metrics: ReleaseGateMetrics = serde_json::from_value(fixture["metrics"].clone())?;
            let targeting: PlayCountryTargetingSpec =
                serde_json::from_value(fixture["targeting"].clone())?;
            let expect_blocked = scenario == "gate_blocked";
            let res = execute_android_governed_release(
                &server.base_url(),
                token,
                &AndroidGovernedReleaseParams {
                    package_name: "com.example.app".to_string(),
                    track: "production".to_string(),
                    version_code: Some(121),
                    release_name: Some("2.1.0".to_string()),
                    user_fraction: Some(0.1),
                    internal_sharing_artifact: None,
                    country_targeting: Some(targeting),
                    release_gate_policy: Some(policy),
                    release_gate_metrics: Some(metrics),
                },
                &retry,
            )?;
            let reqs = server.finish();
            let ok = if expect_blocked {
                res.blocked_by_gate && !res.committed && reqs.is_empty()
            } else {
                !res.blocked_by_gate
                    && res.committed
                    && res
                        .country_matrix
                        .as_ref()
                        .map(|c| c.valid)
                        .unwrap_or(false)
            };
            return Ok((
                ok,
                format!(
                    "play_gate(blocked={},committed={},http_calls={})",
                    res.blocked_by_gate,
                    res.committed,
                    reqs.len()
                ),
            ));
        }
        other => return Err(format!("unknown play_governance_release scenario: {other}").into()),
    };

    let _ = server.finish();
    Ok((ok, detail))
}

fn parse_inline_lockfiles(
    fixture: &serde_json::Value,
) -> Result<Vec<MobileDependency>, FastlaneError> {
    let mut deps = Vec::new();
    if let Some(arr) = fixture.get("lockfiles").and_then(|v| v.as_array()) {
        for item in arr {
            let format = item["format"].as_str().unwrap_or("");
            let file = item["file"].as_str().unwrap_or(format);
            let content = item["content"].as_str().unwrap_or("");
            let mut parsed = match format {
                "package_resolved" => parse_package_resolved(content, file)?,
                "podfile_lock" => parse_podfile_lock(content, file)?,
                "libs_versions_toml" => parse_gradle_libs_versions_toml(content, file)?,
                "gradle_lockfile" => parse_gradle_lockfile(content, file)?,
                other => {
                    return Err(FastlaneError::SupplyChainError {
                        message: format!("unknown inline lockfile format '{other}'"),
                    });
                }
            };
            deps.append(&mut parsed);
        }
    }
    Ok(deps)
}

fn eval_audit_deps(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if fixture
        .get("expect_parse_errors")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let mut rejected = 0usize;
        let mut total = 0usize;
        if let Some(arr) = fixture.get("malformed_cases").and_then(|v| v.as_array()) {
            for item in arr {
                total += 1;
                let format = item["format"].as_str().unwrap_or("");
                let content = item["content"].as_str().unwrap_or("");
                let res = match format {
                    "package_resolved" => parse_package_resolved(content, "bad.resolved"),
                    "podfile_lock" => parse_podfile_lock(content, "Podfile.lock"),
                    "libs_versions_toml" => {
                        parse_gradle_libs_versions_toml(content, "libs.versions.toml")
                    }
                    "gradle_lockfile" => parse_gradle_lockfile(content, "gradle.lockfile"),
                    _ => Err(FastlaneError::SupplyChainError {
                        message: "bad format".to_string(),
                    }),
                };
                if res.is_err() {
                    rejected += 1;
                }
            }
        }
        let ok = total > 0 && rejected == total;
        return Ok((
            ok,
            format!("malformed_lockfiles_rejected={rejected}/{total}"),
        ));
    }

    let deps = parse_inline_lockfiles(fixture)?;
    let opts: DependencyAuditOptions = fixture
        .get("options")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let report = audit_dependencies(&deps, &opts);

    let mut ok = true;
    if let Some(exp_passed) = fixture.get("expected_passed").and_then(|v| v.as_bool()) {
        ok &= report.passed == exp_passed;
    }
    if let Some(exp_count) = fixture.get("expected_dep_count").and_then(|v| v.as_u64()) {
        ok &= report.total_dependencies == exp_count as usize;
    }
    if let Some(exp_purls) = fixture.get("expected_purls").and_then(|v| v.as_array()) {
        let actual_purls: Vec<&str> = report
            .dependencies
            .iter()
            .map(|d| d.purl.as_str())
            .collect();
        for p in exp_purls.iter().filter_map(|v| v.as_str()) {
            ok &= actual_purls.contains(&p);
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_finding_codes")
        .and_then(|v| v.as_array())
    {
        let actual_codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        for c in exp_codes.iter().filter_map(|v| v.as_str()) {
            ok &= actual_codes.contains(&c);
        }
    }
    if let Some(exp_sha1_count) = fixture
        .get("expected_sha1_checksum_count")
        .and_then(|v| v.as_u64())
    {
        let actual_sha1 = report
            .dependencies
            .iter()
            .filter(|d| d.checksum_sha1.is_some())
            .count();
        ok &= actual_sha1 == exp_sha1_count as usize;
    }
    if fixture
        .get("check_github_annotations")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let redactor = SecretRedactor::default();
        let anns = format_audit_annotations(&report, CiProvider::GitHubActions, &redactor);
        ok &= anns.contains("::error");
    }

    Ok((
        ok,
        format!(
            "audit_deps(deps={},errors={},unpinned={},lic_viol={},dups={},passed={})",
            report.total_dependencies,
            report.error_count,
            report.unpinned_count,
            report.license_violation_count,
            report.duplicate_conflict_count,
            report.passed
        ),
    ))
}

fn eval_cyclonedx_sbom(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if let Some(invalid_samples) = fixture
        .get("invalid_sbom_samples")
        .and_then(|v| v.as_array())
    {
        let mut caught = 0usize;
        for sample in invalid_samples {
            let rendered = sample.to_string();
            let rep = validate_cyclonedx_1_5_sbom(&rendered);
            if !rep.valid {
                caught += 1;
            }
        }
        let ok = !invalid_samples.is_empty() && caught == invalid_samples.len();
        return Ok((
            ok,
            format!("invalid_sboms_caught={caught}/{}", invalid_samples.len()),
        ));
    }

    let deps = parse_inline_lockfiles(fixture)?;
    let opts: CycloneDxSbomOptions = fixture
        .get("sbom_options")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();

    let bom1 = generate_cyclonedx_1_5_sbom(&deps, &opts);
    let json1 = serde_json::to_string_pretty(&bom1)?;
    let val = validate_cyclonedx_1_5_sbom(&json1);

    let mut ok = val.valid
        && bom1.bom_format == "CycloneDX"
        && bom1.spec_version == "1.5"
        && bom1.serial_number.starts_with("urn:uuid:");

    if fixture
        .get("check_order_determinism")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let mut rev = deps.clone();
        rev.reverse();
        let bom2 = generate_cyclonedx_1_5_sbom(&rev, &opts);
        let json2 = serde_json::to_string_pretty(&bom2)?;
        ok &= json1 == json2;
    }

    if let Some(exp_count) = fixture
        .get("expected_component_count")
        .and_then(|v| v.as_u64())
    {
        ok &= bom1.components.len() == exp_count as usize;
    }
    if let Some(exp_purls) = fixture.get("expected_purls").and_then(|v| v.as_array()) {
        let actual: Vec<&str> = bom1.components.iter().map(|c| c.purl.as_str()).collect();
        for p in exp_purls.iter().filter_map(|v| v.as_str()) {
            ok &= actual.contains(&p);
        }
    }
    if let Some(min_edges) = fixture.get("min_dependency_edges").and_then(|v| v.as_u64()) {
        ok &= val.dependency_edge_count >= min_edges as usize;
    }

    Ok((
        ok,
        format!(
            "cyclonedx_1_5(components={},edges={},valid={})",
            bom1.components.len(),
            val.dependency_edge_count,
            val.valid
        ),
    ))
}

fn eval_e2e_governed_release(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let retry = RetryPolicy {
        max_retries: 2,
        base_backoff_ms: 1,
        max_backoff_ms: 5,
        honor_retry_after: true,
        retry_statuses: vec![429, 502, 503, 504],
    };

    let deps = parse_inline_lockfiles(fixture)?;
    let audit_opts: DependencyAuditOptions = fixture
        .get("audit_options")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let audit = audit_dependencies(&deps, &audit_opts);

    let sbom = generate_cyclonedx_1_5_sbom(&deps, &CycloneDxSbomOptions::default());
    let sbom_json = serde_json::to_string(&sbom)?;
    let sbom_val = validate_cyclonedx_1_5_sbom(&sbom_json);

    let policy: ReleaseGatePolicy = serde_json::from_value(fixture["gate_policy"].clone())?;
    let mut metrics: ReleaseGateMetrics = serde_json::from_value(fixture["gate_metrics"].clone())?;
    metrics.license_violations = audit.license_violation_count;
    metrics.unpinned_dependencies = audit.unpinned_count;

    let platform = fixture["platform"].as_str().unwrap_or("ios");
    let expect_blocked = fixture["expect_blocked"].as_bool().unwrap_or(false);
    let mut ok = sbom_val.valid;
    let mut stages = vec![
        format!(
            "audit(deps={},lic_viol={})",
            audit.total_dependencies, audit.license_violation_count
        ),
        format!("sbom(1.5,comps={})", sbom.components.len()),
    ];

    if platform == "ios" || platform == "both" {
        let server = start_stateful_asc_release_mock(AscReleaseMockConfig {
            review_poll_states: vec![
                ReviewSubmissionState::WaitingForReview,
                ReviewSubmissionState::InReview,
                ReviewSubmissionState::Complete,
            ],
            ..AscReleaseMockConfig::default()
        })?;
        let res = execute_ios_governed_release(
            &server.base_url(),
            "asc-e2e-token",
            &IosGovernedReleaseParams {
                app_id: "app-e2e".to_string(),
                app_store_version_id: "ver-e2e".to_string(),
                build_id: Some("build-e2e".to_string()),
                platform: "IOS".to_string(),
                phased_release_initial_state: Some(PhasedReleaseState::Active),
                age_rating_declaration_id: Some("age-e2e".to_string()),
                age_rating: Some(AgeRatingDeclarationSpec::default()),
                encryption: Some(AppEncryptionDeclarationSpec {
                    app_id: "app-e2e".to_string(),
                    uses_encryption: true,
                    exempt: true,
                    contains_proprietary_cryptography: false,
                    contains_third_party_cryptography: true,
                    available_on_french_store: true,
                    platform: "IOS".to_string(),
                    app_description: Some("Standard TLS".to_string()),
                }),
                submit_for_review: true,
                poll_until_terminal: true,
                max_polls: 10,
                release_gate_policy: Some(policy.clone()),
                release_gate_metrics: Some(metrics.clone()),
            },
            &retry,
        )?;
        let reqs = server.finish();
        if expect_blocked {
            ok &= res.blocked_by_gate && reqs.is_empty();
            stages.push(format!("ios_blocked(http={})", reqs.len()));
        } else {
            ok &= !res.blocked_by_gate
                && res
                    .phased_release
                    .as_ref()
                    .map(|p| p.state == PhasedReleaseState::Active)
                    .unwrap_or(false)
                && res
                    .review_submission
                    .as_ref()
                    .map(|r| r.final_state == ReviewSubmissionState::Complete)
                    .unwrap_or(false);
            stages.push("ios_released(ACTIVE,COMPLETE)".to_string());
        }
    }

    if platform == "android" || platform == "both" {
        let mut avail = BTreeMap::new();
        avail.insert(
            "production".to_string(),
            PlayTrackCountryAvailability {
                track: "production".to_string(),
                countries: vec![
                    "US".to_string(),
                    "FR".to_string(),
                    "DE".to_string(),
                    "JP".to_string(),
                ],
                rest_of_world: false,
                sync_with_production: true,
            },
        );
        let server = start_stateful_gplay_governance_mock(GplayGovernanceMockConfig {
            track_country_availability: avail,
            ..GplayGovernanceMockConfig::default()
        })?;
        let res = execute_android_governed_release(
            &server.base_url(),
            "ya29.e2e",
            &AndroidGovernedReleaseParams {
                package_name: "com.example.app".to_string(),
                track: "production".to_string(),
                version_code: Some(300),
                release_name: Some("3.0.0".to_string()),
                user_fraction: Some(0.1),
                internal_sharing_artifact: Some(PlayInternalSharingUploadParams {
                    package_name: "com.example.app".to_string(),
                    artifact_kind: PlayArtifactKind::Bundle,
                    artifact_bytes: b"e2e-aab-binary-bytes".to_vec(),
                }),
                country_targeting: Some(PlayCountryTargetingSpec {
                    countries: vec!["US".to_string(), "FR".to_string(), "DE".to_string()],
                    include_rest_of_world: false,
                }),
                release_gate_policy: Some(policy),
                release_gate_metrics: Some(metrics),
            },
            &retry,
        )?;
        let reqs = server.finish();
        if expect_blocked {
            ok &= res.blocked_by_gate && !res.committed && reqs.is_empty();
            stages.push(format!("android_blocked(http={})", reqs.len()));
        } else {
            ok &= !res.blocked_by_gate
                && res.committed
                && res.internal_sharing.is_some()
                && res
                    .country_matrix
                    .as_ref()
                    .map(|c| c.valid)
                    .unwrap_or(false);
            stages.push("android_released(IAS+country+commit)".to_string());
        }
    }

    Ok((ok, stages.join(" -> ")))
}

// ===========================================================================
// Pass 10 Parity Evaluators (xcarchive, StoreKit, Play Feature Delivery AAB, ci-gen, E2E)
// ===========================================================================

fn build_macho_from_arch_uuid_map(
    uuids: &serde_json::Map<String, serde_json::Value>,
    is_dsym: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let filetype = if is_dsym {
        MachoFileType::Dsym
    } else {
        MachoFileType::Execute
    };
    let mut specs: Vec<MachoSliceSpec> = Vec::new();
    for (arch, uuid_val) in uuids {
        let uuid_str = uuid_val.as_str().unwrap_or("");
        let uuid_bytes = parse_macho_uuid_str(uuid_str)?;
        let (cputype, cpusubtype) = match arch.as_str() {
            "arm64" => (CPU_TYPE_ARM64, 0u32),
            "arm64e" => (CPU_TYPE_ARM64, 2u32),
            "x86_64" => (CPU_TYPE_X86_64, 3u32),
            _ => (CPU_TYPE_ARM64, 0u32),
        };
        specs.push(MachoSliceSpec {
            cputype,
            cpusubtype,
            filetype,
            flags: MH_PIE | MH_TWOLEVEL,
            uuid: Some(uuid_bytes),
            build_version: Some(MachoBuildVersionSpec {
                platform_id: 2,
                minos: (16, 0, 0),
                sdk: (18, 0, 0),
                tools: Vec::new(),
            }),
            encryption: Some((0, 0, 0)),
            code_signature: if is_dsym { None } else { Some((0, 0)) },
        });
    }
    if specs.len() == 1 {
        Ok(build_macho_64(&specs[0]))
    } else {
        Ok(build_macho_fat_from_slices(&specs))
    }
}

fn xml_plist_from_kv(entries: &[(&str, &str)], extra_xml: &str) -> String {
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n",
    );
    for (k, v) in entries {
        s.push_str(&format!("  <key>{k}</key><string>{v}</string>\n"));
    }
    s.push_str(extra_xml);
    s.push_str("</dict>\n</plist>\n");
    s
}

fn valid_privacy_manifest_xml() -> Vec<u8> {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>NSPrivacyTracking</key><false/>
  <key>NSPrivacyTrackingDomains</key><array/>
  <key>NSPrivacyCollectedDataTypes</key><array/>
  <key>NSPrivacyAccessedAPITypes</key>
  <array>
    <dict>
      <key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>
      <key>NSPrivacyAccessedAPITypeReasons</key>
      <array><string>CA92.1</string></array>
    </dict>
  </array>
</dict>
</plist>"#
        .as_bytes()
        .to_vec()
}

fn invalid_privacy_manifest_xml() -> Vec<u8> {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>NSPrivacyTracking</key><false/>
  <key>NSPrivacyAccessedAPITypes</key>
  <array>
    <dict>
      <key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>
      <key>NSPrivacyAccessedAPITypeReasons</key>
      <array><string>BOGUS.9</string></array>
    </dict>
  </array>
</dict>
</plist>"#
        .as_bytes()
        .to_vec()
}

fn build_synthetic_xcarchive_map(
    spec: &serde_json::Value,
) -> Result<BTreeMap<String, Vec<u8>>, Box<dyn std::error::Error>> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let prefix = spec
        .get("archive_wrapper_prefix")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let p = |rel: &str| {
        if prefix.is_empty() {
            rel.to_string()
        } else {
            format!("{prefix}/{rel}")
        }
    };

    let use_bplist = spec
        .get("use_bplist")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if let Some(root_raw) = spec.get("raw_root_plist").and_then(|v| v.as_str()) {
        files.insert(p("Info.plist"), root_raw.as_bytes().to_vec());
    } else if !spec
        .get("omit_root_plist")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let app_name = spec["app"]["name"].as_str().unwrap_or("MyApp.app");
        let r_bid = spec["root"]["bundle_id"]
            .as_str()
            .or_else(|| spec["app"]["bundle_id"].as_str())
            .unwrap_or("com.example.app");
        let r_sv = spec["root"]["short_version"]
            .as_str()
            .or_else(|| spec["app"]["short_version"].as_str())
            .unwrap_or("1.0.0");
        let r_bv = spec["root"]["build_version"]
            .as_str()
            .or_else(|| spec["app"]["build_version"].as_str())
            .unwrap_or("100");
        let team = spec["root"]["team"].as_str().unwrap_or("TEAM123456");

        let root_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>ArchiveVersion</key><integer>2</integer>
  <key>Name</key><string>MyApp</string>
  <key>SchemeName</key><string>MyApp</string>
  <key>ApplicationProperties</key>
  <dict>
    <key>ApplicationPath</key><string>Applications/{app_name}</string>
    <key>CFBundleIdentifier</key><string>{r_bid}</string>
    <key>CFBundleShortVersionString</key><string>{r_sv}</string>
    <key>CFBundleVersion</key><string>{r_bv}</string>
    <key>Team</key><string>{team}</string>
  </dict>
</dict>
</plist>"#
        );
        files.insert(p("Info.plist"), root_xml.into_bytes());
    }

    if let Some(app_obj) = spec.get("app").and_then(|v| v.as_object()) {
        let app_name = app_obj
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("MyApp.app");
        let exec_name = app_obj
            .get("executable")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| app_name.strip_suffix(".app").unwrap_or("MyApp"));
        let app_dir = format!("Products/Applications/{app_name}");

        let mut kv: Vec<(&str, &str)> = vec![("CFBundleExecutable", exec_name)];
        if let Some(s) = app_obj.get("bundle_id").and_then(|v| v.as_str()) {
            kv.push(("CFBundleIdentifier", s));
        }
        if let Some(s) = app_obj.get("short_version").and_then(|v| v.as_str()) {
            kv.push(("CFBundleShortVersionString", s));
        }
        if let Some(s) = app_obj.get("build_version").and_then(|v| v.as_str()) {
            kv.push(("CFBundleVersion", s));
        }
        if let Some(s) = app_obj.get("min_os").and_then(|v| v.as_str()) {
            kv.push(("MinimumOSVersion", s));
        }
        let app_plist_bytes = if use_bplist {
            let mut d = BTreeMap::new();
            for (k, v) in kv {
                d.insert(k.to_string(), PlistValue::String(v.to_string()));
            }
            encode_bplist(&PlistValue::Dict(d))?
        } else {
            xml_plist_from_kv(&kv, "").into_bytes()
        };
        files.insert(p(&format!("{app_dir}/Info.plist")), app_plist_bytes);

        if let Some(uuids) = app_obj.get("uuids").and_then(|v| v.as_object()) {
            let macho = build_macho_from_arch_uuid_map(uuids, false)?;
            files.insert(p(&format!("{app_dir}/{exec_name}")), macho);
        } else if app_obj
            .get("corrupt_macho")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            files.insert(
                p(&format!("{app_dir}/{exec_name}")),
                b"NOT_A_VALID_MACHO_BINARY".to_vec(),
            );
        }

        match app_obj.get("privacy").and_then(|v| v.as_str()) {
            Some("valid") | None => {
                if app_obj.get("privacy").and_then(|v| v.as_str()) != Some("missing") {
                    files.insert(
                        p(&format!("{app_dir}/PrivacyInfo.xcprivacy")),
                        valid_privacy_manifest_xml(),
                    );
                }
            }
            Some("invalid") => {
                files.insert(
                    p(&format!("{app_dir}/PrivacyInfo.xcprivacy")),
                    invalid_privacy_manifest_xml(),
                );
            }
            Some("missing") => {}
            _ => {}
        }

        if let Some(ent_obj) = app_obj.get("entitlements").and_then(|v| v.as_object()) {
            let mut extra = String::new();
            if let Some(gta) = ent_obj.get("get_task_allow").and_then(|v| v.as_bool()) {
                extra.push_str(&format!(
                    "  <key>get-task-allow</key><{}/>\n",
                    if gta { "true" } else { "false" }
                ));
            }
            let mut ent_kv: Vec<(&str, &str)> = Vec::new();
            if let Some(aid) = ent_obj
                .get("application_identifier")
                .and_then(|v| v.as_str())
            {
                ent_kv.push(("application-identifier", aid));
            }
            if let Some(tid) = ent_obj.get("team_identifier").and_then(|v| v.as_str()) {
                ent_kv.push(("com.apple.developer.team-identifier", tid));
            }
            if let Some(aps) = ent_obj.get("aps_environment").and_then(|v| v.as_str()) {
                ent_kv.push(("aps-environment", aps));
            }
            let xcent = xml_plist_from_kv(&ent_kv, &extra);
            files.insert(
                p(&format!("{app_dir}/archived-expanded-entitlements.xcent")),
                xcent.into_bytes(),
            );
        }

        if let Some(exts) = spec.get("extensions").and_then(|v| v.as_array()) {
            for ext in exts {
                let ext_name = ext["name"].as_str().unwrap_or("Widget.appex");
                let is_clip = ext
                    .get("is_app_clip")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let ext_exec = ext
                    .get("executable")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| {
                        ext_name
                            .strip_suffix(".appex")
                            .or_else(|| ext_name.strip_suffix(".app"))
                            .unwrap_or("Ext")
                    });
                let ext_dir = if is_clip {
                    format!("{app_dir}/AppClips/{ext_name}")
                } else {
                    format!("{app_dir}/PlugIns/{ext_name}")
                };

                let mut kv: Vec<(&str, &str)> = vec![("CFBundleExecutable", ext_exec)];
                if let Some(s) = ext.get("bundle_id").and_then(|v| v.as_str()) {
                    kv.push(("CFBundleIdentifier", s));
                }
                if let Some(s) = ext.get("short_version").and_then(|v| v.as_str()) {
                    kv.push(("CFBundleShortVersionString", s));
                }
                if let Some(s) = ext.get("build_version").and_then(|v| v.as_str()) {
                    kv.push(("CFBundleVersion", s));
                }
                if let Some(s) = ext.get("min_os").and_then(|v| v.as_str()) {
                    kv.push(("MinimumOSVersion", s));
                }
                let mut extra = String::new();
                if let Some(pt) = ext.get("extension_point").and_then(|v| v.as_str()) {
                    extra.push_str(&format!(
                        "  <key>NSExtension</key><dict><key>NSExtensionPointIdentifier</key><string>{pt}</string></dict>\n"
                    ));
                }
                if ext
                    .get("has_ns_app_clip")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    extra.push_str(
                        "  <key>NSAppClip</key><dict><key>NSAppClipRequestEphemeralUserNotification</key><true/></dict>\n",
                    );
                }

                let ext_plist_bytes = if use_bplist {
                    let mut d = BTreeMap::new();
                    for (k, v) in kv {
                        d.insert(k.to_string(), PlistValue::String(v.to_string()));
                    }
                    if let Some(pt) = ext.get("extension_point").and_then(|v| v.as_str()) {
                        let mut ns = BTreeMap::new();
                        ns.insert(
                            "NSExtensionPointIdentifier".to_string(),
                            PlistValue::String(pt.to_string()),
                        );
                        d.insert("NSExtension".to_string(), PlistValue::Dict(ns));
                    }
                    encode_bplist(&PlistValue::Dict(d))?
                } else {
                    xml_plist_from_kv(&kv, &extra).into_bytes()
                };
                files.insert(p(&format!("{ext_dir}/Info.plist")), ext_plist_bytes);

                if let Some(uuids) = ext.get("uuids").and_then(|v| v.as_object()) {
                    let macho = build_macho_from_arch_uuid_map(uuids, false)?;
                    files.insert(p(&format!("{ext_dir}/{ext_exec}")), macho);
                }

                match ext.get("privacy").and_then(|v| v.as_str()) {
                    Some("valid") => {
                        files.insert(
                            p(&format!("{ext_dir}/PrivacyInfo.xcprivacy")),
                            valid_privacy_manifest_xml(),
                        );
                    }
                    Some("invalid") => {
                        files.insert(
                            p(&format!("{ext_dir}/PrivacyInfo.xcprivacy")),
                            invalid_privacy_manifest_xml(),
                        );
                    }
                    _ => {}
                }
            }
        }

        if let Some(watches) = spec.get("watch_apps").and_then(|v| v.as_array()) {
            for w in watches {
                let w_name = w["name"].as_str().unwrap_or("MyWatch.app");
                let w_exec = w
                    .get("executable")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| w_name.strip_suffix(".app").unwrap_or("MyWatch"));
                let w_dir = format!("{app_dir}/Watch/{w_name}");
                let mut kv: Vec<(&str, &str)> = vec![("CFBundleExecutable", w_exec)];
                if let Some(s) = w.get("bundle_id").and_then(|v| v.as_str()) {
                    kv.push(("CFBundleIdentifier", s));
                }
                if let Some(s) = w.get("short_version").and_then(|v| v.as_str()) {
                    kv.push(("CFBundleShortVersionString", s));
                }
                if let Some(s) = w.get("build_version").and_then(|v| v.as_str()) {
                    kv.push(("CFBundleVersion", s));
                }
                if let Some(s) = w.get("companion_bundle_id").and_then(|v| v.as_str()) {
                    kv.push(("WKCompanionAppBundleIdentifier", s));
                }
                files.insert(
                    p(&format!("{w_dir}/Info.plist")),
                    xml_plist_from_kv(&kv, "").into_bytes(),
                );
                if let Some(uuids) = w.get("uuids").and_then(|v| v.as_object()) {
                    let macho = build_macho_from_arch_uuid_map(uuids, false)?;
                    files.insert(p(&format!("{w_dir}/{w_exec}")), macho);
                }
            }
        }
    }

    if let Some(dsyms) = spec.get("dsyms").and_then(|v| v.as_array()) {
        for d in dsyms {
            let dsym_name = d["name"].as_str().unwrap_or("MyApp.app.dSYM");
            let bin_name = d["binary"].as_str().unwrap_or("MyApp");
            let bid = d
                .get("bundle_id")
                .and_then(|v| v.as_str())
                .unwrap_or("com.apple.xcode.dsym.MyApp");
            files.insert(
                p(&format!("dSYMs/{dsym_name}/Contents/Info.plist")),
                xml_plist_from_kv(&[("CFBundleIdentifier", bid)], "").into_bytes(),
            );
            if let Some(uuids) = d.get("uuids").and_then(|v| v.as_object()) {
                let macho = build_macho_from_arch_uuid_map(uuids, true)?;
                files.insert(
                    p(&format!(
                        "dSYMs/{dsym_name}/Contents/Resources/DWARF/{bin_name}"
                    )),
                    macho,
                );
            }
        }
    }

    Ok(files)
}

fn eval_xcarchive_inspect(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let files = build_synthetic_xcarchive_map(fixture)?;
    let opts = XcarchiveOptions {
        require_app_privacy_manifest: fixture
            .get("require_app_privacy")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        require_appex_privacy_manifest: fixture
            .get("require_appex_privacy")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        require_dsym_match: fixture
            .get("require_dsym_match")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        allow_get_task_allow: fixture
            .get("allow_get_task_allow")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };

    let via_zip = fixture
        .get("via_zip")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let res = if via_zip {
        let mut zw = ZipWriter::new();
        for (k, v) in &files {
            zw.add_stored(k, v);
        }
        let zip_bytes = zw.finish();
        inspect_xcarchive_zip_bytes(&zip_bytes, ZipLimits::default(), &opts)
    } else {
        inspect_xcarchive_map(&files, &opts)
    };

    if fixture
        .get("expect_parse_error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return match res {
            Err(e) => Ok((true, format!("rejected cleanly: {e}"))),
            Ok(r) => Ok((
                false,
                format!("expected parse error, got report valid={}", r.valid),
            )),
        };
    }

    let report = res?;
    let mut ok = true;
    let mut notes = vec![format!(
        "valid={} exts={} watch={} dsyms={} errs={}",
        report.valid,
        report.extensions.len(),
        report.watch_apps.len(),
        report.dsyms.len(),
        report.errors.len()
    )];

    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
            notes.push(format!("valid={} != {exp_valid}", report.valid));
        }
    }
    if let Some(exp_exts) = fixture
        .get("expected_extension_count")
        .and_then(|v| v.as_u64())
    {
        if report.extensions.len() != exp_exts as usize {
            ok = false;
            notes.push(format!("exts={} != {exp_exts}", report.extensions.len()));
        }
    }
    if let Some(exp_watch) = fixture.get("expected_watch_count").and_then(|v| v.as_u64()) {
        if report.watch_apps.len() != exp_watch as usize {
            ok = false;
            notes.push(format!("watch={} != {exp_watch}", report.watch_apps.len()));
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_codes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing error code '{c}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_kinds) = fixture
        .get("expected_extension_kinds")
        .and_then(|v| v.as_array())
    {
        let actual_kinds: Vec<&str> = report
            .extensions
            .iter()
            .filter_map(|e| e.extension_kind.as_deref())
            .collect();
        for k in exp_kinds.iter().filter_map(|v| v.as_str()) {
            if !actual_kinds.contains(&k) {
                ok = false;
                notes.push(format!("missing extension kind '{k}' in {actual_kinds:?}"));
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_storekit_audit(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let raw_json = if let Some(s) = fixture.get("storekit_raw").and_then(|v| v.as_str()) {
        s.to_string()
    } else if let Some(obj) = fixture.get("storekit") {
        serde_json::to_string(obj)?
    } else {
        "{}".to_string()
    };

    let req_locales: Vec<String> = fixture
        .get("required_locales")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let expected_currency = fixture
        .get("expected_currency")
        .and_then(|v| v.as_str())
        .map(String::from);

    let res = validate_storekit_str(
        &raw_json,
        &StoreKitValidationOptions {
            required_locales: req_locales,
            expected_currency,
        },
    );

    if fixture
        .get("expect_parse_error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return match res {
            Err(e) => Ok((true, format!("rejected malformed storekit: {e}"))),
            Ok(r) => Ok((
                false,
                format!("expected parse error, got valid={}", r.valid),
            )),
        };
    }

    let report = res?;
    let mut ok = true;
    let mut notes = vec![format!(
        "valid={} products={} groups={} subs={} offers={} errs={}",
        report.valid,
        report.product_count,
        report.subscription_group_count,
        report.subscription_count,
        report.offer_count,
        report.errors.len()
    )];

    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
            notes.push(format!("valid={} != {exp_valid}", report.valid));
        }
    }
    if let Some(exp_products) = fixture
        .get("expected_product_count")
        .and_then(|v| v.as_u64())
    {
        if report.product_count != exp_products as usize {
            ok = false;
            notes.push(format!(
                "products={} != {exp_products}",
                report.product_count
            ));
        }
    }
    if let Some(exp_subs) = fixture
        .get("expected_subscription_count")
        .and_then(|v| v.as_u64())
    {
        if report.subscription_count != exp_subs as usize {
            ok = false;
            notes.push(format!("subs={} != {exp_subs}", report.subscription_count));
        }
    }
    if let Some(exp_offers) = fixture.get("expected_offer_count").and_then(|v| v.as_u64()) {
        if report.offer_count != exp_offers as usize {
            ok = false;
            notes.push(format!("offers={} != {exp_offers}", report.offer_count));
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_codes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing error code '{c}' in {actual:?}"));
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn parse_delivery_mode(raw: &str) -> PlayModuleDeliveryMode {
    match raw {
        "install_time" => PlayModuleDeliveryMode::InstallTime,
        "on_demand" => PlayModuleDeliveryMode::OnDemand,
        "conditional" => PlayModuleDeliveryMode::Conditional,
        "fast_follow" => PlayModuleDeliveryMode::FastFollow,
        "base" => PlayModuleDeliveryMode::Base,
        _ => PlayModuleDeliveryMode::Unknown,
    }
}

fn deterministic_payload(seed: u32, len: usize) -> Vec<u8> {
    let mut state = if seed == 0 { 0x9e37_79b9 } else { seed };
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.push((state & 0xff) as u8);
    }
    out
}

fn build_synthetic_pfd_aab_bytes(spec: &serde_json::Value) -> Vec<u8> {
    let mut zw = ZipWriter::new();

    let base_pkg = spec["base"]["package_name"]
        .as_str()
        .unwrap_or("com.example.app");
    let base_manifest = encode_aapt_manifest(&AabManifestSpec {
        package_name: Some(base_pkg.to_string()),
        version_code: Some(spec["base"]["version_code"].as_i64().unwrap_or(100)),
        version_name: Some(
            spec["base"]["version_name"]
                .as_str()
                .unwrap_or("2.0.0")
                .to_string(),
        ),
        min_sdk_version: Some(spec["base"]["min_sdk"].as_i64().unwrap_or(24)),
        target_sdk_version: Some(spec["base"]["target_sdk"].as_i64().unwrap_or(34)),
        compile_sdk_version: Some(34),
        debuggable: Some(spec["base"]["debuggable"].as_bool().unwrap_or(false)),
        ..AabManifestSpec::default()
    });
    zw.add_stored("base/manifest/AndroidManifest.xml", &base_manifest);

    let base_dex_bytes = spec["base"]["dex_bytes"].as_u64().unwrap_or(1024) as usize;
    zw.add_stored(
        "base/dex/classes.dex",
        &deterministic_payload(1, base_dex_bytes),
    );

    if let Some(abis) = spec["base"]["abi_sizes"].as_object() {
        for (idx, (abi, sz)) in abis.iter().enumerate() {
            let n = sz.as_u64().unwrap_or(512) as usize;
            zw.add_stored(
                format!("base/lib/{abi}/libcore.so"),
                &deterministic_payload((idx as u32) + 10, n),
            );
        }
    }
    if let Some(densities) = spec["base"]["densities"].as_array() {
        for d in densities.iter().filter_map(|v| v.as_str()) {
            zw.add_stored(format!("base/res/drawable-{d}/ic.png"), b"PNG");
        }
    }
    if let Some(langs) = spec["base"]["languages"].as_array() {
        for l in langs.iter().filter_map(|v| v.as_str()) {
            zw.add_stored(format!("base/res/values-{l}/strings.xml"), b"<r/>");
        }
    }

    let split_abi = spec["bundle_config"]["split_abi"].as_bool().unwrap_or(true);
    let split_density = spec["bundle_config"]["split_density"]
        .as_bool()
        .unwrap_or(true);
    let split_language = spec["bundle_config"]["split_language"]
        .as_bool()
        .unwrap_or(true);
    let split_dims = vec![
        BundleSplitDimension {
            dimension: SplitDimensionKind::Abi,
            negate: !split_abi,
            suffix_stripping_enabled: false,
            default_suffix: None,
        },
        BundleSplitDimension {
            dimension: SplitDimensionKind::ScreenDensity,
            negate: !split_density,
            suffix_stripping_enabled: false,
            default_suffix: None,
        },
        BundleSplitDimension {
            dimension: SplitDimensionKind::Language,
            negate: !split_language,
            suffix_stripping_enabled: false,
            default_suffix: None,
        },
    ];
    let bc = encode_bundle_config_detailed(&BundleConfigDetails {
        bundletool_version: Some("1.17.1".to_string()),
        bundle_type: BundleType::Regular,
        split_dimensions: split_dims,
        split_abi_enabled: split_abi,
        split_density_enabled: split_density,
        split_language_enabled: split_language,
        ..BundleConfigDetails::default()
    });
    zw.add_stored("BundleConfig.pb", &bc);

    if let Some(mods) = spec.get("feature_modules").and_then(|v| v.as_array()) {
        for (idx, m) in mods.iter().enumerate() {
            let dir_name = m["dir_name"].as_str().unwrap_or("feature_mod");
            if m.get("corrupt_manifest")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                zw.add_stored(
                    format!("{dir_name}/manifest/AndroidManifest.xml"),
                    &[
                        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    ],
                );
                continue;
            }
            let mut conditions = Vec::new();
            if let Some(conds) = m.get("conditions").and_then(|v| v.as_array()) {
                for c in conds {
                    match c["kind"].as_str().unwrap_or("") {
                        "min_sdk" => {
                            conditions.push(PlayFeatureCondition::MinSdk {
                                value: c["value"].as_i64().unwrap_or(26),
                            });
                        }
                        "device_feature" => {
                            conditions.push(PlayFeatureCondition::DeviceFeature {
                                name: c["name"]
                                    .as_str()
                                    .unwrap_or("android.hardware.camera.ar")
                                    .to_string(),
                            });
                        }
                        "user_countries" => {
                            let cs: Vec<String> = c["countries"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|x| x.as_str().map(String::from))
                                        .collect()
                                })
                                .unwrap_or_default();
                            conditions.push(PlayFeatureCondition::UserCountries {
                                exclude: c["exclude"].as_bool().unwrap_or(false),
                                countries: cs,
                            });
                        }
                        _ => {}
                    }
                }
            }
            let uses_splits: Vec<String> = m
                .get("uses_splits")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();

            let fspec = AabFeatureModuleSpec {
                package_name: m
                    .get("package_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(base_pkg)
                    .to_string(),
                split_name: m
                    .get("split_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(dir_name)
                    .to_string(),
                delivery_mode: m
                    .get("delivery")
                    .and_then(|v| v.as_str())
                    .map(parse_delivery_mode),
                extra_conflicting_delivery: m
                    .get("conflicting_delivery")
                    .and_then(|v| v.as_str())
                    .map(parse_delivery_mode),
                removable: m.get("removable").and_then(|v| v.as_bool()),
                fusing_include: m.get("fusing").and_then(|v| v.as_bool()),
                instant: m.get("instant").and_then(|v| v.as_bool()),
                title: Some(format!("@string/title_{dir_name}")),
                conditions,
                emit_empty_conditions: m
                    .get("emit_empty_conditions")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                uses_splits,
            };
            let mf_bytes = encode_aapt_feature_manifest(&fspec);
            zw.add_stored(
                format!("{dir_name}/manifest/AndroidManifest.xml"),
                &mf_bytes,
            );

            let dex_sz = m.get("dex_bytes").and_then(|v| v.as_u64()).unwrap_or(512) as usize;
            zw.add_stored(
                format!("{dir_name}/dex/classes.dex"),
                &deterministic_payload((idx as u32) + 100, dex_sz),
            );
            if let Some(abis) = m.get("abi_sizes").and_then(|v| v.as_object()) {
                for (a_idx, (abi, sz)) in abis.iter().enumerate() {
                    let n = sz.as_u64().unwrap_or(256) as usize;
                    zw.add_stored(
                        format!("{dir_name}/lib/{abi}/libfeat.so"),
                        &deterministic_payload((idx as u32) * 10 + (a_idx as u32) + 200, n),
                    );
                }
            }
        }
    }

    zw.finish()
}

fn eval_aab_feature_delivery(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let aab_bytes = build_synthetic_pfd_aab_bytes(fixture);

    if fixture
        .get("verify_default_budgets")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        assert_eq!(DEFAULT_PLAY_MAX_BASE_BYTES, 150 * 1024 * 1024);
        assert_eq!(DEFAULT_PLAY_MAX_INSTALL_TIME_BYTES, 200 * 1024 * 1024);
    }

    let limits = if let Some(cap) = fixture.get("zip_limit_bytes").and_then(|v| v.as_u64()) {
        ZipLimits {
            max_total_uncompressed_bytes: cap as usize,
            max_entry_uncompressed_bytes: cap as usize,
            ..ZipLimits::default()
        }
    } else {
        ZipLimits::default()
    };

    let opts = AabBudgetOptions {
        min_target_sdk: fixture
            .get("min_target_sdk")
            .and_then(|v| v.as_i64())
            .unwrap_or(34),
        max_base_bytes: fixture
            .get("max_base_bytes")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(DEFAULT_PLAY_MAX_BASE_BYTES),
        max_install_time_bytes: fixture
            .get("max_install_time_bytes")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(DEFAULT_PLAY_MAX_INSTALL_TIME_BYTES),
        require_abi_splits: fixture
            .get("require_abi_splits")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        require_density_splits: fixture
            .get("require_density_splits")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        require_language_splits: fixture
            .get("require_language_splits")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        require_64bit_abi: fixture
            .get("require_64bit_abi")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
    };

    let res = validate_aab_feature_delivery_bytes(&aab_bytes, limits, &opts);
    if fixture
        .get("expect_parse_error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return match res {
            Err(e) => Ok((true, format!("rejected cleanly: {e}"))),
            Ok(r) => Ok((false, format!("expected error, got valid={}", r.valid))),
        };
    }

    let report = res?;
    let mut ok = true;
    let mut notes = vec![format!(
        "valid={} mods={} base={}B install={}B on_demand={}B errs={} warns={}",
        report.valid,
        report.modules.len(),
        report.base_download_bytes,
        report.install_time_download_bytes,
        report.on_demand_download_bytes,
        report.errors.len(),
        report.warnings.len()
    )];

    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
            notes.push(format!("valid={} != {exp_valid}", report.valid));
        }
    }
    if let Some(exp_mods) = fixture
        .get("expected_module_count")
        .and_then(|v| v.as_u64())
    {
        if report.modules.len() != exp_mods as usize {
            ok = false;
            notes.push(format!("mods={} != {exp_mods}", report.modules.len()));
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_codes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing error code '{c}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_warns) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        for c in exp_warns.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing warning code '{c}' in {actual:?}"));
            }
        }
    }
    if fixture
        .get("expect_on_demand_exempt")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && report.on_demand_download_bytes <= report.max_install_time_bytes
    {
        ok = false;
        notes.push("expected on_demand bytes > max_install_time_bytes while valid".to_string());
    }

    Ok((ok, notes.join("; ")))
}

fn eval_ci_gen_workflow(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ff_src = fixture["fastfile"].as_str().unwrap_or("");
    let prov = CiGenProvider::parse_str(fixture["provider"].as_str().unwrap_or("github"))?;
    let opts = CiGenOptions {
        provider: prov,
        workflow_name: fixture
            .get("workflow_name")
            .and_then(|v| v.as_str())
            .unwrap_or("Mobile CI/CD")
            .to_string(),
        default_branch: fixture
            .get("default_branch")
            .and_then(|v| v.as_str())
            .unwrap_or("main")
            .to_string(),
        xcode_version: fixture
            .get("xcode_version")
            .and_then(|v| v.as_str())
            .unwrap_or("16.2")
            .to_string(),
        java_version: fixture
            .get("java_version")
            .and_then(|v| v.as_str())
            .unwrap_or("17")
            .to_string(),
        fastlane_rs_version: "0.2.0".to_string(),
        ios_signing_override: None,
        android_signing_override: None,
    };

    let res1 = generate_ci_workflow_from_fastfile(ff_src, &opts)?;
    let res2 = generate_ci_workflow_from_fastfile(ff_src, &opts)?;
    validate_generated_workflow(&res1)?;

    let mut ok = res1.yaml == res2.yaml;
    let mut notes = vec![format!(
        "provider={:?} file={} lanes={} secrets={} pinned={}",
        res1.provider,
        res1.filename,
        res1.inspection.lanes.len(),
        res1.required_secrets.len(),
        res1.pinned_actions.len()
    )];
    if res1.yaml != res2.yaml {
        notes.push("non-deterministic YAML output".to_string());
    }

    if let Some(exp_fn) = fixture.get("expected_filename").and_then(|v| v.as_str()) {
        if res1.filename != exp_fn {
            ok = false;
            notes.push(format!("filename={} != {exp_fn}", res1.filename));
        }
    }
    if let Some(exp_lanes) = fixture.get("expected_lane_count").and_then(|v| v.as_u64()) {
        if res1.inspection.lanes.len() != exp_lanes as usize {
            ok = false;
            notes.push(format!(
                "lanes={} != {exp_lanes}",
                res1.inspection.lanes.len()
            ));
        }
    }
    if let Some(exp_ios_sig) = fixture.get("expected_ios_signing").and_then(|v| v.as_str()) {
        let expected = match exp_ios_sig {
            "match" => IosSigningMode::Match,
            "app_store_connect_api_key" => IosSigningMode::AppStoreConnectApiKey,
            _ => IosSigningMode::None,
        };
        if res1.inspection.ios_signing_mode != expected {
            ok = false;
            notes.push(format!(
                "ios_signing={:?} != {:?}",
                res1.inspection.ios_signing_mode, expected
            ));
        }
    }
    if let Some(exp_and_sig) = fixture
        .get("expected_android_signing")
        .and_then(|v| v.as_str())
    {
        let expected = match exp_and_sig {
            "keystore_and_play" => AndroidSigningMode::KeystoreAndPlay,
            "keystore" => AndroidSigningMode::Keystore,
            _ => AndroidSigningMode::None,
        };
        if res1.inspection.android_signing_mode != expected {
            ok = false;
            notes.push(format!(
                "android_signing={:?} != {:?}",
                res1.inspection.android_signing_mode, expected
            ));
        }
    }
    if let Some(exp_secs) = fixture.get("expected_secrets").and_then(|v| v.as_array()) {
        for s in exp_secs.iter().filter_map(|v| v.as_str()) {
            if !res1.required_secrets.iter().any(|r| r == s) {
                ok = false;
                notes.push(format!(
                    "missing secret '{s}' in {:?}",
                    res1.required_secrets
                ));
            }
        }
    }
    if let Some(must_contain) = fixture.get("must_contain").and_then(|v| v.as_array()) {
        for needle in must_contain.iter().filter_map(|v| v.as_str()) {
            if !res1.yaml.contains(needle) {
                ok = false;
                notes.push(format!("yaml missing '{needle}'"));
            }
        }
    }
    if let Some(must_not) = fixture.get("must_not_contain").and_then(|v| v.as_array()) {
        for needle in must_not.iter().filter_map(|v| v.as_str()) {
            if res1.yaml.contains(needle) {
                ok = false;
                notes.push(format!("yaml unexpectedly contained '{needle}'"));
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_e2e_preupload_readiness(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut ok = true;
    let mut stages = Vec::new();
    let expect_all_pass = fixture
        .get("expect_all_pass")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    if let Some(xc_spec) = fixture.get("xcarchive") {
        let files = build_synthetic_xcarchive_map(xc_spec)?;
        let report = inspect_xcarchive_map(&files, &XcarchiveOptions::default())?;
        if expect_all_pass {
            ok &= report.valid;
            stages.push(format!("xcarchive(valid,exts={})", report.extensions.len()));
        } else {
            ok &= !report.valid;
            stages.push(format!("xcarchive(blocked,errs={})", report.errors.len()));
        }
    }

    if let Some(sk_spec) = fixture.get("storekit") {
        let raw = serde_json::to_string(sk_spec)?;
        let req_locales: Vec<String> = fixture
            .get("required_locales")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let report = validate_storekit_str(
            &raw,
            &StoreKitValidationOptions {
                required_locales: req_locales,
                expected_currency: None,
            },
        )?;
        if expect_all_pass {
            ok &= report.valid;
            stages.push(format!(
                "storekit(valid,subs={})",
                report.subscription_count
            ));
        } else {
            ok &= !report.valid;
            stages.push(format!("storekit(blocked,errs={})", report.errors.len()));
        }
    }

    if let Some(aab_spec) = fixture.get("aab") {
        let aab_bytes = build_synthetic_pfd_aab_bytes(aab_spec);
        let opts = AabBudgetOptions {
            max_base_bytes: aab_spec
                .get("max_base_bytes")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(DEFAULT_PLAY_MAX_BASE_BYTES),
            max_install_time_bytes: aab_spec
                .get("max_install_time_bytes")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(DEFAULT_PLAY_MAX_INSTALL_TIME_BYTES),
            ..AabBudgetOptions::default()
        };
        let report = validate_aab_feature_delivery_bytes(&aab_bytes, ZipLimits::default(), &opts)?;
        if expect_all_pass {
            ok &= report.valid;
            stages.push(format!("aab(valid,mods={})", report.modules.len()));
        } else {
            ok &= !report.valid;
            stages.push(format!("aab(blocked,errs={})", report.errors.len()));
        }
    }

    if let Some(ci_specs) = fixture.get("ci_providers").and_then(|v| v.as_array()) {
        let ff_src = fixture["fastfile"].as_str().unwrap_or("");
        for p_val in ci_specs {
            let prov = CiGenProvider::parse_str(p_val.as_str().unwrap_or("github"))?;
            let res = generate_ci_workflow_from_fastfile(
                ff_src,
                &CiGenOptions {
                    provider: prov,
                    ..CiGenOptions::default()
                },
            )?;
            validate_generated_workflow(&res)?;
            stages.push(format!("ci_gen({:?},ok)", prov));
        }
    }

    Ok((ok, stages.join(" -> ")))
}

// ===========================================================================
// Pass 11 Parity Evaluators (CMS Provisioning Matrix, Native Screenshots, Staged Release Train)
// ===========================================================================

fn render_plist_value_xml(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Bool(true) => "<true/>".to_string(),
        serde_json::Value::Bool(false) => "<false/>".to_string(),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                format!("<integer>{i}</integer>")
            } else {
                format!("<real>{n}</real>")
            }
        }
        serde_json::Value::String(s) => format!("<string>{s}</string>"),
        serde_json::Value::Array(items) => {
            let mut s = String::from("<array>");
            for item in items {
                s.push_str(&render_plist_value_xml(item));
            }
            s.push_str("</array>");
            s
        }
        serde_json::Value::Object(map) => {
            let mut s = String::from("<dict>");
            for (k, v) in map {
                s.push_str(&format!("<key>{k}</key>{}", render_plist_value_xml(v)));
            }
            s.push_str("</dict>");
            s
        }
        serde_json::Value::Null => "<string></string>".to_string(),
    }
}

struct SyntheticCmsProfile {
    bytes: Vec<u8>,
    cert_sha1s: Vec<String>,
    cert_sha256s: Vec<String>,
}

fn build_synthetic_cms_mobileprovision(
    spec: &serde_json::Value,
) -> Result<SyntheticCmsProfile, Box<dyn std::error::Error>> {
    if let Some(raw_hex) = spec.get("raw_hex").and_then(|v| v.as_str()) {
        return Ok(SyntheticCmsProfile {
            bytes: hex_decode(raw_hex)?,
            cert_sha1s: Vec::new(),
            cert_sha256s: Vec::new(),
        });
    }
    if let Some(raw_text) = spec.get("raw_text").and_then(|v| v.as_str()) {
        return Ok(SyntheticCmsProfile {
            bytes: raw_text.as_bytes().to_vec(),
            cert_sha1s: Vec::new(),
            cert_sha256s: Vec::new(),
        });
    }

    let mut cert_sha1s = Vec::new();
    let mut cert_sha256s = Vec::new();
    let mut cert_b64_entries = Vec::new();
    let mut signer_certs_der = Vec::new();

    if let Some(certs_arr) = spec
        .get("developer_certificates")
        .and_then(|v| v.as_array())
    {
        for c in certs_arr {
            if let Some(corrupt_b64) = c.get("corrupt_base64").and_then(|v| v.as_str()) {
                cert_b64_entries.push(corrupt_b64.to_string());
                continue;
            }
            if let Some(corrupt_der_hex) = c.get("corrupt_der_hex").and_then(|v| v.as_str()) {
                let der = hex_decode(corrupt_der_hex)?;
                cert_sha1s.push(hex_encode(&sha1(&der)));
                cert_sha256s.push(hex_encode(&sha256(&der)));
                cert_b64_entries.push(base64_encode(&der));
                continue;
            }
            let xspec = TestX509Spec {
                serial_bytes: vec![0x01, 0x23, 0x45, (cert_b64_entries.len() as u8) + 1],
                subject_cn: c["subject_cn"]
                    .as_str()
                    .unwrap_or("Apple Distribution: Example Corp (TEAM123456)")
                    .to_string(),
                subject_ou: c["subject_ou"].as_str().unwrap_or("TEAM123456").to_string(),
                subject_o: c["subject_o"]
                    .as_str()
                    .unwrap_or("Example Corp")
                    .to_string(),
                subject_c: c["subject_c"].as_str().unwrap_or("US").to_string(),
                issuer_cn: c["issuer_cn"]
                    .as_str()
                    .unwrap_or("Apple Worldwide Developer Relations Certification Authority")
                    .to_string(),
                issuer_o: c["issuer_o"].as_str().unwrap_or("Apple Inc.").to_string(),
                not_before_asn1: c["not_before_asn1"]
                    .as_str()
                    .unwrap_or("250101000000Z")
                    .to_string(),
                not_after_asn1: c["not_after_asn1"]
                    .as_str()
                    .unwrap_or("280101000000Z")
                    .to_string(),
            };
            let der = build_x509_cert_der(&xspec);
            cert_sha1s.push(hex_encode(&sha1(&der)));
            cert_sha256s.push(hex_encode(&sha256(&der)));
            cert_b64_entries.push(base64_encode(&der));
            if c.get("also_cms_signer")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                signer_certs_der.push(der);
            }
        }
    }

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n",
    );
    if let Some(uuid) = spec.get("uuid").and_then(|v| v.as_str()) {
        xml.push_str(&format!("  <key>UUID</key><string>{uuid}</string>\n"));
    }
    if let Some(name) = spec.get("name").and_then(|v| v.as_str()) {
        xml.push_str(&format!("  <key>Name</key><string>{name}</string>\n"));
    }
    if let Some(app_id_name) = spec.get("app_id_name").and_then(|v| v.as_str()) {
        xml.push_str(&format!(
            "  <key>AppIDName</key><string>{app_id_name}</string>\n"
        ));
    }
    if let Some(teams) = spec.get("team_identifier").and_then(|v| v.as_array()) {
        xml.push_str("  <key>TeamIdentifier</key><array>");
        for t in teams.iter().filter_map(|v| v.as_str()) {
            xml.push_str(&format!("<string>{t}</string>"));
        }
        xml.push_str("</array>\n");
    }
    if let Some(team_name) = spec.get("team_name").and_then(|v| v.as_str()) {
        xml.push_str(&format!(
            "  <key>TeamName</key><string>{team_name}</string>\n"
        ));
    }
    if let Some(prefixes) = spec
        .get("application_identifier_prefix")
        .and_then(|v| v.as_array())
    {
        xml.push_str("  <key>ApplicationIdentifierPrefix</key><array>");
        for p in prefixes.iter().filter_map(|v| v.as_str()) {
            xml.push_str(&format!("<string>{p}</string>"));
        }
        xml.push_str("</array>\n");
    }
    if let Some(plats) = spec.get("platform").and_then(|v| v.as_array()) {
        xml.push_str("  <key>Platform</key><array>");
        for p in plats.iter().filter_map(|v| v.as_str()) {
            xml.push_str(&format!("<string>{p}</string>"));
        }
        xml.push_str("</array>\n");
    }
    if let Some(created) = spec.get("creation_date").and_then(|v| v.as_str()) {
        xml.push_str(&format!(
            "  <key>CreationDate</key><date>{created}</date>\n"
        ));
    }
    if let Some(exp) = spec.get("expiration_date").and_then(|v| v.as_str()) {
        xml.push_str(&format!("  <key>ExpirationDate</key><date>{exp}</date>\n"));
    }
    if let Some(ttl) = spec.get("time_to_live").and_then(|v| v.as_i64()) {
        xml.push_str(&format!(
            "  <key>TimeToLive</key><integer>{ttl}</integer>\n"
        ));
    }
    if let Some(devs) = spec.get("provisioned_devices").and_then(|v| v.as_array()) {
        xml.push_str("  <key>ProvisionedDevices</key><array>");
        for d in devs.iter().filter_map(|v| v.as_str()) {
            xml.push_str(&format!("<string>{d}</string>"));
        }
        xml.push_str("</array>\n");
    }
    if let Some(all_dev) = spec.get("provisions_all_devices").and_then(|v| v.as_bool()) {
        xml.push_str(&format!(
            "  <key>ProvisionsAllDevices</key>{}\n",
            if all_dev { "<true/>" } else { "<false/>" }
        ));
    }
    if !cert_b64_entries.is_empty() {
        xml.push_str("  <key>DeveloperCertificates</key><array>");
        for b64 in &cert_b64_entries {
            xml.push_str(&format!("<data>{b64}</data>"));
        }
        xml.push_str("</array>\n");
    }
    if let Some(ent_obj) = spec.get("entitlements").and_then(|v| v.as_object()) {
        xml.push_str("  <key>Entitlements</key><dict>\n");
        for (k, v) in ent_obj {
            xml.push_str(&format!(
                "    <key>{k}</key>{}\n",
                render_plist_value_xml(v)
            ));
        }
        xml.push_str("  </dict>\n");
    }
    xml.push_str("</dict>\n</plist>\n");

    let envelope_mode = spec
        .get("envelope")
        .and_then(|v| v.as_str())
        .unwrap_or("cms_der");
    let bytes = match envelope_mode {
        "raw_xml" => xml.into_bytes(),
        "legacy_cms" => wrap_plist_in_cms_envelope(&xml),
        _ => build_cms_signed_mobileprovision(&xml, &signer_certs_der),
    };
    Ok(SyntheticCmsProfile {
        bytes,
        cert_sha1s,
        cert_sha256s,
    })
}

fn eval_provisioning_matrix(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if let Some(malformed_arr) = fixture.get("malformed_cases").and_then(|v| v.as_array()) {
        let mut rejected = 0usize;
        for case in malformed_arr {
            let synth = build_synthetic_cms_mobileprovision(case)?;
            if parse_mobileprovision_cms(&synth.bytes).is_err() {
                rejected += 1;
            }
        }
        let ok = !malformed_arr.is_empty() && rejected == malformed_arr.len();
        return Ok((
            ok,
            format!(
                "malformed_mobileprovision_rejected={rejected}/{}",
                malformed_arr.len()
            ),
        ));
    }

    let SyntheticCmsProfile {
        bytes: raw_profile,
        cert_sha1s: expected_sha1s,
        cert_sha256s: expected_sha256s,
    } = build_synthetic_cms_mobileprovision(&fixture["profile"])?;

    let target_val = &fixture["target"];
    let channel = DistributionChannel::parse_str(
        target_val
            .get("channel")
            .and_then(|v| v.as_str())
            .unwrap_or("app-store"),
    )?;
    let mut app_entitlements = None;
    if let Some(ent_obj) = target_val
        .get("app_entitlements")
        .and_then(|v| v.as_object())
    {
        let mut ent_xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>",
        );
        for (k, v) in ent_obj {
            ent_xml.push_str(&format!("<key>{k}</key>{}", render_plist_value_xml(v)));
        }
        ent_xml.push_str("</dict></plist>");
        app_entitlements = Some(parse_entitlements_bytes(ent_xml.as_bytes())?);
    }

    let expected_cert_thumbprint = if let Some(idx) = target_val
        .get("match_cert_sha256_index")
        .and_then(|v| v.as_u64())
    {
        expected_sha256s.get(idx as usize).cloned()
    } else if let Some(idx) = target_val
        .get("match_cert_sha1_index")
        .and_then(|v| v.as_u64())
    {
        expected_sha1s.get(idx as usize).cloned()
    } else {
        target_val
            .get("expected_cert_thumbprint")
            .and_then(|v| v.as_str())
            .map(String::from)
    };

    let target = SigningMatrixTarget {
        channel,
        now_unix: target_val
            .get("now_unix")
            .and_then(|v| v.as_i64())
            .unwrap_or(1_760_000_000),
        expiry_warning_days: target_val
            .get("expiry_warning_days")
            .and_then(|v| v.as_u64())
            .unwrap_or(30) as u32,
        bundle_id: target_val
            .get("bundle_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        team_id: target_val
            .get("team_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        app_entitlements,
        required_devices: target_val
            .get("required_devices")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        require_explicit_app_id: target_val
            .get("require_explicit_app_id")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        required_aps_environment: target_val
            .get("required_aps_environment")
            .and_then(|v| v.as_str())
            .map(String::from),
        required_associated_domains: target_val
            .get("required_associated_domains")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        required_app_groups: target_val
            .get("required_app_groups")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        required_keychain_groups: target_val
            .get("required_keychain_groups")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        expected_cert_thumbprint,
        target_name: target_val
            .get("target_name")
            .and_then(|v| v.as_str())
            .map(String::from),
    };

    let report = if let Some(xc_spec) = fixture.get("xcarchive") {
        let mut files = build_synthetic_xcarchive_map(xc_spec)?;
        if fixture
            .get("embed_profile_in_xcarchive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let app_name = xc_spec["app"]["name"].as_str().unwrap_or("MyApp.app");
            files.insert(
                format!("Products/Applications/{app_name}/embedded.mobileprovision"),
                raw_profile.clone(),
            );
            validate_xcarchive_map_signing(&files, None, &target)?
        } else {
            validate_xcarchive_map_signing(&files, Some(&raw_profile), &target)?
        }
    } else {
        let parsed = parse_mobileprovision_cms(&raw_profile)?;
        validate_signing_matrix(&parsed, &target)
    };

    let mut ok = true;
    let mut notes = vec![format!(
        "valid={} channel={} strict_der={} certs={} devices={} errs={} warns={}",
        report.valid,
        report.profile.channel.as_str(),
        report.profile.cms_envelope.parsed_strict_der,
        report.profile.developer_certificates.len(),
        report.profile.provisioned_devices.len(),
        report.errors.len(),
        report.warnings.len()
    )];

    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
            notes.push(format!(
                "valid={} != {exp_valid} (errors={:?})",
                report.valid, report.errors
            ));
        }
    }
    if let Some(exp_der) = fixture.get("expected_strict_der").and_then(|v| v.as_bool()) {
        ok &= report.profile.cms_envelope.parsed_strict_der == exp_der;
        if exp_der {
            ok &= report.profile.cms_envelope.content_type_oid.as_deref()
                == Some(OID_PKCS7_SIGNED_DATA);
            ok &= report
                .profile
                .cms_envelope
                .encap_content_type_oid
                .as_deref()
                == Some(OID_PKCS7_DATA);
        }
    }
    if let Some(exp_chan) = fixture
        .get("expected_profile_channel")
        .and_then(|v| v.as_str())
    {
        ok &= report.profile.channel.as_str() == exp_chan;
    }
    if fixture
        .get("verify_cert_thumbprints")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        for (i, exp_s1) in expected_sha1s.iter().enumerate() {
            let actual_s1 = report
                .profile
                .developer_certificates
                .get(i)
                .map(|c| c.sha1_thumbprint.as_str())
                .unwrap_or("");
            ok &= actual_s1 == exp_s1;
        }
        for (i, exp_s256) in expected_sha256s.iter().enumerate() {
            let actual_s256 = report
                .profile
                .developer_certificates
                .get(i)
                .map(|c| c.sha256_thumbprint.as_str())
                .unwrap_or("");
            ok &= actual_s256 == exp_s256;
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_codes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing error code '{c}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_warns) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        for c in exp_warns.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing warning code '{c}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_missing) = fixture
        .get("expected_missing_devices")
        .and_then(|v| v.as_array())
    {
        for d in exp_missing.iter().filter_map(|v| v.as_str()) {
            if !report.missing_device_udids.iter().any(|m| m == d) {
                ok = false;
                notes.push(format!("missing device '{d}' not reported"));
            }
        }
    }
    if let Some(exp_prefix) = fixture
        .get("expected_app_id_prefix")
        .and_then(|v| v.as_str())
    {
        ok &= report
            .profile
            .application_identifier_prefix
            .iter()
            .any(|p| p == exp_prefix);
    }

    Ok((ok, notes.join("; ")))
}

fn build_synthetic_screenshot_map(
    assets_val: &[serde_json::Value],
) -> Result<BTreeMap<String, Vec<u8>>, Box<dyn std::error::Error>> {
    let mut map = BTreeMap::new();
    for item in assets_val {
        let base_path = item["path"].as_str().unwrap_or("en-US/1.png");
        let fmt = item["format"].as_str().unwrap_or("png");
        let repeat = item
            .get("repeat_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(1) as usize;

        let bytes = match fmt {
            "png" => {
                let w = item["width"].as_u64().unwrap_or(1320) as u32;
                let h = item["height"].as_u64().unwrap_or(2868) as u32;
                let ct = item.get("color_type").and_then(|v| v.as_u64()).unwrap_or(2) as u8;
                let trns = item
                    .get("with_trns")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut png = build_png_bytes(w, h, ct, trns);
                if let Some(bad_depth) = item.get("bad_bit_depth").and_then(|v| v.as_u64()) {
                    if let Some(slot) = png.get_mut(24) {
                        *slot = bad_depth as u8;
                    }
                    if let Some(region) = png.get(12..29) {
                        let crc = crc32_ieee(region);
                        let crc_bytes = crc.to_be_bytes();
                        if let Some(dest) = png.get_mut(29..33) {
                            dest.copy_from_slice(&crc_bytes);
                        }
                    }
                }
                if item
                    .get("corrupt_crc")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    if let Some(slot) = png.get_mut(32) {
                        *slot ^= 0xFF;
                    }
                }
                png
            }
            "jpeg" => {
                let w = item["width"].as_u64().unwrap_or(1290) as u16;
                let h = item["height"].as_u64().unwrap_or(2796) as u16;
                let prog = item
                    .get("progressive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let comps = item.get("components").and_then(|v| v.as_u64()).unwrap_or(3) as u8;
                let exif = item
                    .get("with_exif_and_com")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut jpg = build_jpeg_bytes(w, h, prog, comps, exif);
                if let Some(trunc) = item.get("truncate_at").and_then(|v| v.as_u64()) {
                    jpg.truncate(trunc as usize);
                }
                jpg
            }
            "raw_hex" => hex_decode(item["hex"].as_str().unwrap_or(""))?,
            _ => item["text"]
                .as_str()
                .unwrap_or("not-an-image")
                .as_bytes()
                .to_vec(),
        };

        if repeat <= 1 {
            map.insert(base_path.to_string(), bytes);
        } else {
            for idx in 1..=repeat {
                let numbered = if let Some((stem, ext)) = base_path.rsplit_once('.') {
                    format!("{stem}_{idx:02}.{ext}")
                } else {
                    format!("{base_path}_{idx:02}")
                };
                map.insert(numbered, bytes.clone());
            }
        }
    }
    Ok(map)
}

fn eval_screenshot_preflight(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let platform = ScreenshotPlatform::parse_str(
        fixture
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or("ios"),
    )?;
    let assets_arr = fixture
        .get("assets")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let assets = build_synthetic_screenshot_map(assets_arr)?;
    let opts: ScreenshotValidationOptions = fixture
        .get("options")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();

    let report = validate_screenshots_map(platform, &assets, &opts);
    let mut ok = true;
    let mut notes = vec![format!(
        "platform={} valid={} assets={}/{} locales={} errs={} warns={}",
        report.platform.as_str(),
        report.valid,
        report.valid_assets,
        report.total_assets,
        report.locales_found.len(),
        report.errors.len(),
        report.warnings.len()
    )];

    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
            notes.push(format!(
                "valid={} != {exp_valid} (errs={:?})",
                report.valid, report.errors
            ));
        }
    }
    if let Some(exp_valid_assets) = fixture
        .get("expected_valid_assets")
        .and_then(|v| v.as_u64())
    {
        ok &= report.valid_assets == exp_valid_assets as usize;
    }
    if let Some(exp_invalid_assets) = fixture
        .get("expected_invalid_assets")
        .and_then(|v| v.as_u64())
    {
        ok &= report.invalid_assets == exp_invalid_assets as usize;
    }
    if let Some(exp_slots) = fixture.get("expected_slots").and_then(|v| v.as_object()) {
        for (path, slot_val) in exp_slots {
            let exp_slot = slot_val.as_str();
            let actual = report
                .assets
                .iter()
                .find(|a| a.path == *path)
                .and_then(|a| a.slot.as_deref());
            if actual != exp_slot {
                ok = false;
                notes.push(format!("slot({path})={actual:?} != {exp_slot:?}"));
            }
        }
    }
    if let Some(exp_missing) = fixture
        .get("expected_missing_locales")
        .and_then(|v| v.as_array())
    {
        for loc in exp_missing.iter().filter_map(|v| v.as_str()) {
            if !report.missing_required_locales.iter().any(|m| m == loc) {
                ok = false;
                notes.push(format!("missing locale '{loc}' not reported"));
            }
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_codes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing error code '{c}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_warns) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        for c in exp_warns.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing warning code '{c}' in {actual:?}"));
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn parse_f64_or_special(v: &serde_json::Value) -> f64 {
    if let Some(n) = v.as_f64() {
        return n;
    }
    match v.as_str().unwrap_or("") {
        "NaN" => f64::NAN,
        "Infinity" => f64::INFINITY,
        "-Infinity" => f64::NEG_INFINITY,
        _ => 0.0,
    }
}

fn parse_telemetry_value(v: &serde_json::Value) -> StageTelemetry {
    StageTelemetry {
        crash_free_sessions_pct: parse_f64_or_special(&v["crash_free_sessions_pct"]),
        anr_rate_pct: v
            .get("anr_rate_pct")
            .filter(|x| !x.is_null())
            .map(parse_f64_or_special),
        cold_start_p95_ms: v
            .get("cold_start_p95_ms")
            .filter(|x| !x.is_null())
            .map(parse_f64_or_special),
        baseline_cold_start_p95_ms: v
            .get("baseline_cold_start_p95_ms")
            .filter(|x| !x.is_null())
            .map(parse_f64_or_special),
        soak_hours: v
            .get("soak_hours")
            .map(parse_f64_or_special)
            .unwrap_or(24.0),
        active_users: v
            .get("active_users")
            .and_then(|x| x.as_u64())
            .unwrap_or(1000),
        observed_at_unix: v
            .get("observed_at_unix")
            .and_then(|x| x.as_i64())
            .unwrap_or(1_760_000_000),
        notes: v.get("notes").and_then(|x| x.as_str()).map(String::from),
    }
}

fn eval_release_train(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let policy: ReleaseTrainPolicy = fixture
        .get("policy")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();

    if fixture
        .get("expect_policy_error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let res = ReleaseTrain::new("bad-train", "ios", "1.0.0", "1", policy);
        return Ok((
            res.is_err(),
            format!("invalid_policy_rejected={}", res.is_err()),
        ));
    }

    let train_id = fixture["train_id"].as_str().unwrap_or("train-1");
    let platform = fixture["platform"].as_str().unwrap_or("android");
    let version = fixture["version"].as_str().unwrap_or("2.4.0");
    let build = fixture["build"].as_str().unwrap_or("240");
    let start_first = fixture
        .get("start_at_first_stage")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut train = if start_first {
        ReleaseTrain::start_at_first_stage(train_id, platform, version, build, policy)?
    } else {
        ReleaseTrain::new(train_id, platform, version, build, policy)?
    };

    let signing_alg = fixture
        .get("signing_alg")
        .and_then(|v| v.as_str())
        .unwrap_or("hmac");
    let (sign_key, verify_key, wrong_verify_key) = if signing_alg == "es256" {
        let (priv_pem, pub_pem) = es256_generate_keypair_pem()?;
        let (_, wrong_pub_pem) = es256_generate_keypair_pem()?;
        (
            AuditSigningKey::Es256PrivateKeyPem(priv_pem),
            AuditVerificationKey::Es256PublicKeyPem(pub_pem),
            AuditVerificationKey::Es256PublicKeyPem(wrong_pub_pem),
        )
    } else {
        let secret = fixture
            .get("signing_secret")
            .and_then(|v| v.as_str())
            .unwrap_or("release-train-test-signing-key");
        (
            AuditSigningKey::HmacSha256(secret.to_string()),
            AuditVerificationKey::HmacSha256(secret.to_string()),
            AuditVerificationKey::HmacSha256("wrong-signing-key".to_string()),
        )
    };

    let mut actual_decisions = Vec::new();
    let mut failed_gates = Vec::new();
    if let Some(steps) = fixture.get("steps").and_then(|v| v.as_array()) {
        for step in steps {
            let op = step
                .get("op")
                .and_then(|v| v.as_str())
                .unwrap_or("evaluate");
            let eval = match op {
                "resume" => resume_halted_train(
                    &mut train,
                    step["operator"].as_str().unwrap_or("release-captain"),
                    step["reason"].as_str().unwrap_or("hotfix verified"),
                    step["timestamp_unix"].as_i64().unwrap_or(1_760_100_000),
                    &sign_key,
                )?,
                "manual_rollback" => manual_rollback_train(
                    &mut train,
                    step["operator"].as_str().unwrap_or("release-captain"),
                    step["reason"].as_str().unwrap_or("manual rollback"),
                    step["timestamp_unix"].as_i64().unwrap_or(1_760_100_000),
                    &sign_key,
                )?,
                _ => {
                    let telem = parse_telemetry_value(&step["telemetry"]);
                    evaluate_train_step(&mut train, &telem, &sign_key)?
                }
            };
            actual_decisions.push(eval.decision.as_str().to_string());
            for gc in &eval.gate_checks {
                if gc.outcome != GateOutcome::Pass {
                    failed_gates.push(gc.gate.clone());
                }
            }
        }
    }

    let serialized = serde_json::to_string(&train)?;
    let reloaded: ReleaseTrain = serde_json::from_str(&serialized)?;
    let audit_rep = verify_audit_trail(&reloaded.audit_trail, &verify_key);

    let mut ok = audit_rep.valid && audit_rep.entries_verified == reloaded.audit_trail.len();
    let mut notes = vec![format!(
        "state={} pct={:.1}% decisions={:?} audit={}/{} alg={}",
        reloaded.state.as_str(),
        reloaded.current_rollout_pct,
        actual_decisions,
        audit_rep.entries_verified,
        reloaded.audit_trail.len(),
        signing_alg
    )];

    if let Some(exp_state) = fixture.get("expected_final_state").and_then(|v| v.as_str()) {
        if reloaded.state.as_str() != exp_state {
            ok = false;
            notes.push(format!("state={} != {exp_state}", reloaded.state.as_str()));
        }
    }
    if let Some(exp_pct) = fixture
        .get("expected_final_rollout_pct")
        .and_then(|v| v.as_f64())
    {
        if (reloaded.current_rollout_pct - exp_pct).abs() > 1e-6 {
            ok = false;
            notes.push(format!("pct={} != {exp_pct}", reloaded.current_rollout_pct));
        }
    }
    if let Some(exp_decs) = fixture.get("expected_decisions").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_decs
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        if actual_decisions != exp {
            ok = false;
            notes.push(format!("decisions={actual_decisions:?} != {exp:?}"));
        }
    }
    if let Some(exp_gates) = fixture
        .get("expected_failed_gates")
        .and_then(|v| v.as_array())
    {
        for g in exp_gates.iter().filter_map(|v| v.as_str()) {
            if !failed_gates.iter().any(|fg| fg == g) {
                ok = false;
                notes.push(format!("missing failed gate '{g}' in {failed_gates:?}"));
            }
        }
    }

    if fixture
        .get("test_tamper_detection")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let wrong_rep = verify_audit_trail(&reloaded.audit_trail, &wrong_verify_key);
        ok &= !wrong_rep.valid;

        let mut tampered_field = reloaded.audit_trail.clone();
        if let Some(first) = tampered_field.first_mut() {
            first.payload.to_rollout_pct += 1.0;
        }
        let field_rep = verify_audit_trail(&tampered_field, &verify_key);
        ok &= !field_rep.valid;

        if reloaded.audit_trail.len() >= 2 {
            let mut deleted = reloaded.audit_trail.clone();
            deleted.remove(0);
            let del_rep = verify_audit_trail(&deleted, &verify_key);
            ok &= !del_rep.valid;
        }
        notes.push("tamper_detection=verified".to_string());
    }

    Ok((ok, notes.join("; ")))
}

fn eval_e2e_pass11(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut ok = true;
    let mut stages = Vec::new();

    if let Some(prov_spec) = fixture.get("signing_check") {
        let (p_ok, p_detail) = eval_provisioning_matrix(prov_spec)?;
        ok &= p_ok;
        stages.push(format!("signing({p_detail})"));
    }
    if let Some(ios_sc) = fixture.get("ios_screenshots") {
        let (s_ok, s_detail) = eval_screenshot_preflight(ios_sc)?;
        ok &= s_ok;
        stages.push(format!("ios_shots({s_detail})"));
    }
    if let Some(play_sc) = fixture.get("play_screenshots") {
        let (s_ok, s_detail) = eval_screenshot_preflight(play_sc)?;
        ok &= s_ok;
        stages.push(format!("play_shots({s_detail})"));
    }
    if let Some(train_spec) = fixture.get("train_check") {
        let (t_ok, t_detail) = eval_release_train(train_spec)?;
        ok &= t_ok;
        stages.push(format!("train({t_detail})"));
    }

    Ok((ok, stages.join(" -> ")))
}

// ===========================================================================
// Pass 12 Parity Evaluators
// (Binary .ipa/.apk Preflight, diff-builds, ProGuard/R8 Retrace, SARIF 2.1.0)
// ===========================================================================

fn build_pass12_macho(slices_val: &[serde_json::Value]) -> Vec<u8> {
    let mut specs = Vec::new();
    for s in slices_val {
        let arch = s.get("arch").and_then(|v| v.as_str()).unwrap_or("arm64");
        let (cputype, cpusubtype) = match arch {
            "arm64e" => (CPU_TYPE_ARM64, 2),
            "x86_64" => (CPU_TYPE_X86_64, 0),
            _ => (CPU_TYPE_ARM64, 0),
        };
        let uuid = s
            .get("uuid")
            .and_then(|v| v.as_str())
            .and_then(|u| parse_macho_uuid_str(u).ok());
        let build_version = s.get("minos").and_then(|v| v.as_str()).map(|ms| {
            let mut parts = ms.split('.').filter_map(|p| p.parse::<u16>().ok());
            let maj = parts.next().unwrap_or(16);
            let min = parts.next().unwrap_or(0) as u8;
            let pat = parts.next().unwrap_or(0) as u8;
            MachoBuildVersionSpec {
                platform_id: if arch == "x86_64" { 7 } else { 2 },
                minos: (maj, min, pat),
                sdk: (18, 0, 0),
                tools: Vec::new(),
            }
        });
        let code_signature = if s
            .get("code_signed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            Some((0, 64))
        } else {
            None
        };
        specs.push(MachoSliceSpec {
            cputype,
            cpusubtype,
            filetype: MachoFileType::Execute,
            flags: MH_TWOLEVEL | MH_PIE,
            uuid,
            build_version,
            encryption: None,
            code_signature,
        });
    }
    if specs.is_empty() {
        Vec::new()
    } else if specs.len() == 1 {
        build_macho_64(&specs[0])
    } else {
        build_macho_fat_from_slices(&specs)
    }
}

fn build_pass12_privacy_xml(spec: &serde_json::Value) -> Vec<u8> {
    if let Some(raw) = spec.as_str() {
        return raw.as_bytes().to_vec();
    }
    let tracking = spec
        .get("tracking")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut apis = String::new();
    if let (Some(cat), Some(reason)) = (
        spec.get("api_category").and_then(|v| v.as_str()),
        spec.get("api_reason").and_then(|v| v.as_str()),
    ) {
        apis = format!(
            "<dict><key>NSPrivacyAccessedAPIType</key><string>{cat}</string><key>NSPrivacyAccessedAPITypeReasons</key><array><string>{reason}</string></array></dict>"
        );
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>NSPrivacyTracking</key>{}<key>NSPrivacyTrackingDomains</key><array/><key>NSPrivacyCollectedDataTypes</key><array/><key>NSPrivacyAccessedAPITypes</key><array>{apis}</array></dict></plist>",
        if tracking { "<true/>" } else { "<false/>" }
    )
    .into_bytes()
}

fn build_synthetic_pass12_ipa(
    spec: &serde_json::Value,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let app_name = spec["app_name"].as_str().unwrap_or("MyApp.app");
    let app_prefix = format!("Payload/{app_name}/");
    let plist_format = spec
        .get("plist_format")
        .and_then(|v| v.as_str())
        .unwrap_or("xml");

    let mut dict = BTreeMap::new();
    if let Some(bid) = spec.get("bundle_id").and_then(|v| v.as_str()) {
        dict.insert(
            "CFBundleIdentifier".to_string(),
            PlistValue::String(bid.to_string()),
        );
    }
    if let Some(dn) = spec.get("display_name").and_then(|v| v.as_str()) {
        dict.insert(
            "CFBundleDisplayName".to_string(),
            PlistValue::String(dn.to_string()),
        );
    }
    if let Some(sv) = spec.get("short_version").and_then(|v| v.as_str()) {
        dict.insert(
            "CFBundleShortVersionString".to_string(),
            PlistValue::String(sv.to_string()),
        );
    }
    if let Some(bv) = spec.get("build_version").and_then(|v| v.as_str()) {
        dict.insert(
            "CFBundleVersion".to_string(),
            PlistValue::String(bv.to_string()),
        );
    }
    if let Some(mo) = spec.get("min_os").and_then(|v| v.as_str()) {
        dict.insert(
            "MinimumOSVersion".to_string(),
            PlistValue::String(mo.to_string()),
        );
    }
    if let Some(ex) = spec.get("executable_name").and_then(|v| v.as_str()) {
        dict.insert(
            "CFBundleExecutable".to_string(),
            PlistValue::String(ex.to_string()),
        );
    }
    if let Some(pn) = spec.get("platform_name").and_then(|v| v.as_str()) {
        dict.insert(
            "DTPlatformName".to_string(),
            PlistValue::String(pn.to_string()),
        );
    }
    if let Some(fams) = spec.get("device_families").and_then(|v| v.as_array()) {
        dict.insert(
            "UIDeviceFamily".to_string(),
            PlistValue::Array(
                fams.iter()
                    .filter_map(|v| v.as_i64().map(PlistValue::Integer))
                    .collect(),
            ),
        );
    }
    if let Some(usage) = spec.get("usage_descriptions").and_then(|v| v.as_object()) {
        for (k, v) in usage {
            if let Some(s) = v.as_str() {
                dict.insert(k.clone(), PlistValue::String(s.to_string()));
            }
        }
    }
    if let Some(bg) = spec.get("background_modes").and_then(|v| v.as_array()) {
        dict.insert(
            "UIBackgroundModes".to_string(),
            PlistValue::Array(
                bg.iter()
                    .filter_map(|v| v.as_str().map(|s| PlistValue::String(s.to_string())))
                    .collect(),
            ),
        );
    }
    if spec
        .get("ats_allows_arbitrary_loads")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let mut ats = BTreeMap::new();
        ats.insert("NSAllowsArbitraryLoads".to_string(), PlistValue::Bool(true));
        dict.insert("NSAppTransportSecurity".to_string(), PlistValue::Dict(ats));
    }
    if spec
        .get("export_compliance_declared")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        dict.insert(
            "ITSAppUsesNonExemptEncryption".to_string(),
            PlistValue::Bool(false),
        );
    }

    let info_bytes = if plist_format == "bplist" {
        encode_bplist(&PlistValue::Dict(dict))?
    } else {
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n",
        );
        for (k, v) in &dict {
            xml.push_str(&format!("  <key>{k}</key>{}\n", plist_value_to_xml(v)));
        }
        xml.push_str("</dict>\n</plist>\n");
        xml.into_bytes()
    };

    let mut zw = ZipWriter::new();
    zw.add_deflated(format!("{app_prefix}Info.plist"), &info_bytes);

    if let (Some(exec_name), Some(slices)) = (
        spec.get("executable_name").and_then(|v| v.as_str()),
        spec.get("macho_slices").and_then(|v| v.as_array()),
    ) {
        let macho = build_pass12_macho(slices);
        zw.add_stored(format!("{app_prefix}{exec_name}"), &macho);
    }

    if let Some(prof_spec) = spec.get("profile") {
        let synth = build_synthetic_cms_mobileprovision(prof_spec)?;
        zw.add_deflated(
            format!("{app_prefix}embedded.mobileprovision"),
            &synth.bytes,
        );
    }

    if let Some(pm_spec) = spec.get("app_privacy_manifest") {
        let pm_bytes = build_pass12_privacy_xml(pm_spec);
        zw.add_deflated(format!("{app_prefix}PrivacyInfo.xcprivacy"), &pm_bytes);
    }

    if let Some(fws) = spec.get("frameworks").and_then(|v| v.as_array()) {
        for fw in fws {
            let name = fw["name"].as_str().unwrap_or("Core.framework");
            let fw_prefix = format!("{app_prefix}Frameworks/{name}/");
            let exec = name.strip_suffix(".framework").unwrap_or("Core");
            let fw_info = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{}</string><key>CFBundleShortVersionString</key><string>{}</string><key>MinimumOSVersion</key><string>{}</string><key>CFBundleExecutable</key><string>{exec}</string></dict></plist>",
                fw.get("bundle_id").and_then(|v| v.as_str()).unwrap_or("com.example.fw"),
                fw.get("short_version").and_then(|v| v.as_str()).unwrap_or("1.0.0"),
                fw.get("min_os").and_then(|v| v.as_str()).unwrap_or("16.0"),
            );
            zw.add_deflated(format!("{fw_prefix}Info.plist"), fw_info.as_bytes());
            if let Some(slices) = fw.get("macho_slices").and_then(|v| v.as_array()) {
                let macho = build_pass12_macho(slices);
                zw.add_stored(format!("{fw_prefix}{exec}"), &macho);
            }
            if fw
                .get("has_privacy_manifest")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                let pm = build_pass12_privacy_xml(&serde_json::json!({ "tracking": false }));
                zw.add_deflated(format!("{fw_prefix}PrivacyInfo.xcprivacy"), &pm);
            }
            if let Some(extra) = fw.get("extra_bytes").and_then(|v| v.as_u64()) {
                zw.add_deflated(format!("{fw_prefix}data.bin"), &vec![b'F'; extra as usize]);
            }
        }
    }

    if let Some(exts) = spec.get("extensions").and_then(|v| v.as_array()) {
        for ext in exts {
            let name = ext["name"].as_str().unwrap_or("Widget.appex");
            let ext_prefix = format!("{app_prefix}PlugIns/{name}/");
            let exec = name.strip_suffix(".appex").unwrap_or("Widget");
            let ext_point = ext
                .get("extension_point")
                .and_then(|v| v.as_str())
                .unwrap_or("com.apple.widgetkit-extension");
            let ext_info = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{}</string><key>CFBundleShortVersionString</key><string>{}</string><key>CFBundleVersion</key><string>{}</string><key>MinimumOSVersion</key><string>{}</string><key>CFBundleExecutable</key><string>{exec}</string><key>NSExtension</key><dict><key>NSExtensionPointIdentifier</key><string>{ext_point}</string></dict></dict></plist>",
                ext.get("bundle_id").and_then(|v| v.as_str()).unwrap_or("com.example.ext"),
                ext.get("short_version").and_then(|v| v.as_str()).unwrap_or("1.0.0"),
                ext.get("build_version").and_then(|v| v.as_str()).unwrap_or("1"),
                ext.get("min_os").and_then(|v| v.as_str()).unwrap_or("16.0"),
            );
            zw.add_deflated(format!("{ext_prefix}Info.plist"), ext_info.as_bytes());
            if let Some(slices) = ext.get("macho_slices").and_then(|v| v.as_array()) {
                let macho = build_pass12_macho(slices);
                zw.add_stored(format!("{ext_prefix}{exec}"), &macho);
            }
            if ext
                .get("has_privacy_manifest")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                let pm = build_pass12_privacy_xml(&serde_json::json!({ "tracking": false }));
                zw.add_deflated(format!("{ext_prefix}PrivacyInfo.xcprivacy"), &pm);
            }
            if let Some(extra) = ext.get("extra_bytes").and_then(|v| v.as_u64()) {
                zw.add_deflated(format!("{ext_prefix}ext.bin"), &vec![b'E'; extra as usize]);
            }
        }
    }

    if let Some(assets) = spec.get("assets").and_then(|v| v.as_array()) {
        for a in assets {
            let rel = a["rel_path"].as_str().unwrap_or("Assets.car");
            let sz = a.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(1024) as usize;
            let deflated = a.get("deflated").and_then(|v| v.as_bool()).unwrap_or(true);
            let data = if deflated {
                vec![b'A'; sz]
            } else {
                (0..sz).map(|i| ((i * 29 + 13) & 0xff) as u8).collect()
            };
            if deflated {
                zw.add_deflated(format!("{app_prefix}{rel}"), &data);
            } else {
                zw.add_stored(format!("{app_prefix}{rel}"), &data);
            }
        }
    }

    Ok(zw.finish())
}

fn plist_value_to_xml(v: &PlistValue) -> String {
    match v {
        PlistValue::String(s) => format!("<string>{s}</string>"),
        PlistValue::Integer(n) => format!("<integer>{n}</integer>"),
        PlistValue::Real(r) => format!("<real>{r}</real>"),
        PlistValue::Bool(true) => "<true/>".to_string(),
        PlistValue::Bool(false) => "<false/>".to_string(),
        PlistValue::Date(d) => format!("<date>{d}</date>"),
        PlistValue::Data(b) => format!("<data>{b}</data>"),
        PlistValue::Array(arr) => {
            let inner: String = arr.iter().map(plist_value_to_xml).collect();
            format!("<array>{inner}</array>")
        }
        PlistValue::Dict(map) => {
            let mut inner = String::new();
            for (k, val) in map {
                inner.push_str(&format!("<key>{k}</key>{}", plist_value_to_xml(val)));
            }
            format!("<dict>{inner}</dict>")
        }
    }
}

fn build_synthetic_pass12_apk(spec: &serde_json::Value) -> Vec<u8> {
    let enc = match spec
        .get("axml_encoding")
        .and_then(|v| v.as_str())
        .unwrap_or("utf8")
    {
        "utf16le" => AxmlStringPoolEncoding::Utf16Le,
        _ => AxmlStringPoolEncoding::Utf8,
    };
    let perms: Vec<String> = spec
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let axml = if spec
        .get("corrupt_axml")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        vec![0x03, 0x00, 0x08, 0x00, 0xff, 0xff, 0x00, 0x00]
    } else {
        encode_axml_manifest(
            &AxmlManifestSpec {
                package_name: spec
                    .get("package_name")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                version_code: spec.get("version_code").and_then(|v| v.as_i64()),
                version_name: spec
                    .get("version_name")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                min_sdk_version: spec.get("min_sdk").and_then(|v| v.as_i64()),
                target_sdk_version: spec.get("target_sdk").and_then(|v| v.as_i64()),
                compile_sdk_version: spec.get("compile_sdk").and_then(|v| v.as_i64()),
                permissions: perms,
                debuggable: spec.get("debuggable").and_then(|v| v.as_bool()),
                allow_backup: spec.get("allow_backup").and_then(|v| v.as_bool()),
                uses_cleartext_traffic: spec
                    .get("uses_cleartext_traffic")
                    .and_then(|v| v.as_bool()),
                application_name: None,
            },
            enc,
        )
    };

    let sign_v1 = spec
        .get("sign_v1")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sign_v2 = spec
        .get("sign_v2")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sign_v3 = spec
        .get("sign_v3")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let malformed_sig = spec
        .get("malformed_sig_block")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tamper_entry = spec.get("tamper_v1_entry").and_then(|v| v.as_str());

    let mut entries: Vec<(String, Vec<u8>, bool)> =
        vec![("AndroidManifest.xml".to_string(), axml, false)];
    if let Some(dexes) = spec.get("dex_files").and_then(|v| v.as_array()) {
        for d in dexes {
            let name = d["name"].as_str().unwrap_or("classes.dex").to_string();
            let sz = d.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(1024) as usize;
            let defl = d.get("deflated").and_then(|v| v.as_bool()).unwrap_or(true);
            let data = if defl {
                vec![b'D'; sz]
            } else {
                (0..sz).map(|i| ((i * 23 + 5) & 0xff) as u8).collect()
            };
            entries.push((name, data, defl));
        }
    }
    if let Some(libs) = spec.get("native_libs").and_then(|v| v.as_array()) {
        for lib in libs {
            let abi = lib["abi"].as_str().unwrap_or("arm64-v8a");
            let file = lib["lib"].as_str().unwrap_or("libapp.so");
            let sz = lib
                .get("size_bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or(2048) as usize;
            let data: Vec<u8> = (0..sz).map(|i| ((i * 13 + 3) & 0xff) as u8).collect();
            entries.push((format!("lib/{abi}/{file}"), data, false));
        }
    }
    if let Some(res_list) = spec.get("resources").and_then(|v| v.as_array()) {
        for r in res_list {
            let p = r["path"].as_str().unwrap_or("resources.arsc").to_string();
            let sz = r.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(1024) as usize;
            let defl = r.get("deflated").and_then(|v| v.as_bool()).unwrap_or(true);
            entries.push((p, vec![b'R'; sz], defl));
        }
    }

    let mut zw = ZipWriter::new()
        .with_apk_sig_block_v2(sign_v2)
        .with_apk_sig_block_v3(sign_v3);
    if malformed_sig {
        // Header size 64 != footer size 40 with valid magic -> malformed APK Signing Block
        let mut bad_block = Vec::new();
        bad_block.extend_from_slice(&64u64.to_le_bytes());
        bad_block.extend_from_slice(&[0u8; 16]);
        bad_block.extend_from_slice(&40u64.to_le_bytes());
        bad_block.extend_from_slice(b"APK Sig Block 42");
        zw = zw.with_raw_apk_sig_block(bad_block);
    }

    let signed_refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, b, _)| (n.as_str(), b.as_slice()))
        .collect();
    let v1_files = if sign_v1 {
        Some(build_jar_manifest_and_sf(&signed_refs, false))
    } else {
        None
    };

    for (name, mut data, defl) in entries {
        if tamper_entry.is_some_and(|t| t == name) {
            if let Some(first) = data.first_mut() {
                *first ^= 0xff;
            }
        }
        if defl {
            zw.add_deflated(name, &data);
        } else {
            zw.add_stored(name, &data);
        }
    }

    if let Some((mf, sf)) = v1_files {
        zw.add_stored("META-INF/MANIFEST.MF", &mf);
        zw.add_stored("META-INF/CERT.SF", &sf);
        zw.add_stored("META-INF/CERT.RSA", b"PKCS7_CERT_BLOCK");
    }

    zw.finish()
}

fn build_synthetic_pass12_aab(spec: &serde_json::Value) -> Vec<u8> {
    let perms: Vec<String> = spec
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let manifest = encode_aapt_manifest(&AabManifestSpec {
        package_name: spec
            .get("package_name")
            .and_then(|v| v.as_str())
            .map(String::from),
        version_code: spec.get("version_code").and_then(|v| v.as_i64()),
        version_name: spec
            .get("version_name")
            .and_then(|v| v.as_str())
            .map(String::from),
        min_sdk_version: spec.get("min_sdk").and_then(|v| v.as_i64()),
        target_sdk_version: spec.get("target_sdk").and_then(|v| v.as_i64()),
        compile_sdk_version: spec.get("target_sdk").and_then(|v| v.as_i64()),
        debuggable: spec.get("debuggable").and_then(|v| v.as_bool()),
        allow_backup: Some(false),
        uses_cleartext_traffic: Some(false),
        application_name: None,
        permissions: perms,
        components: Vec::new(),
    });
    let bundle_cfg = encode_bundle_config_detailed(&BundleConfigDetails {
        bundletool_version: Some("1.17.1".to_string()),
        split_dimensions: vec![
            BundleSplitDimension {
                dimension: SplitDimensionKind::Abi,
                negate: false,
                suffix_stripping_enabled: false,
                default_suffix: None,
            },
            BundleSplitDimension {
                dimension: SplitDimensionKind::ScreenDensity,
                negate: false,
                suffix_stripping_enabled: false,
                default_suffix: None,
            },
            BundleSplitDimension {
                dimension: SplitDimensionKind::Language,
                negate: false,
                suffix_stripping_enabled: false,
                default_suffix: None,
            },
        ],
        ..BundleConfigDetails::default()
    });
    let mut zw = ZipWriter::new();
    zw.add_stored("BundleConfig.pb", &bundle_cfg);
    zw.add_stored("base/manifest/AndroidManifest.xml", &manifest);
    let base_bytes = spec
        .get("base_payload_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(2048) as usize;
    let dex_data: Vec<u8> = (0..base_bytes)
        .map(|i| ((i * 17 + 9) & 0xff) as u8)
        .collect();
    zw.add_stored("base/dex/classes.dex", &dex_data);
    if let Some(abis) = spec.get("native_abis").and_then(|v| v.as_array()) {
        for abi in abis.iter().filter_map(|v| v.as_str()) {
            zw.add_stored(
                format!("base/lib/{abi}/libapp.so"),
                b"\x7fELF\x02\x01\x01\x00",
            );
        }
    }
    if spec.get("signed").and_then(|v| v.as_bool()).unwrap_or(true) {
        zw.add_stored("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n");
        zw.add_stored("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n\r\n");
        zw.add_stored("META-INF/CERT.RSA", b"PKCS7_CERT_BLOCK");
    }
    zw.finish()
}

fn eval_inspect_ipa_detailed(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if let Some(cases) = fixture.get("malformed_cases").and_then(|v| v.as_array()) {
        let mut rejected = 0usize;
        for c in cases {
            let bytes = match c["type"].as_str().unwrap_or("") {
                "empty" => Vec::new(),
                "missing_info_plist" => {
                    let mut zw = ZipWriter::new();
                    zw.add_stored("Payload/App.app/README.txt", b"no info plist");
                    zw.finish()
                }
                "path_traversal" => {
                    let mut zw = ZipWriter::new();
                    zw.add_stored("../evil.plist", b"nope");
                    zw.finish()
                }
                _ => c["text"].as_str().unwrap_or("garbage").as_bytes().to_vec(),
            };
            if inspect_ipa_detailed_bytes(&bytes, ZipLimits::default()).is_err() {
                rejected += 1;
            }
        }
        let ok = !cases.is_empty() && rejected == cases.len();
        return Ok((
            ok,
            format!("malformed_ipa_rejected={rejected}/{}", cases.len()),
        ));
    }

    let ipa_bytes = build_synthetic_pass12_ipa(&fixture["ipa"])?;
    let report = inspect_ipa_detailed_bytes(&ipa_bytes, ZipLimits::default())?;

    let mut ok = true;
    let mut notes = vec![format!(
        "valid={} bid={:?} archs={:?} fws={} exts={} errs={} warns={}",
        report.valid,
        report.bundle_identifier,
        report.architectures,
        report.frameworks.len(),
        report.extensions.len(),
        report.errors.len(),
        report.warnings.len()
    )];

    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
            notes.push(format!(
                "valid={} != {exp_valid} errs={:?}",
                report.valid, report.errors
            ));
        }
    }
    if let Some(exp_bid) = fixture.get("expected_bundle_id").and_then(|v| v.as_str()) {
        ok &= report.bundle_identifier.as_deref() == Some(exp_bid);
    }
    if let Some(exp_fmt) = fixture
        .get("expected_plist_format")
        .and_then(|v| v.as_str())
    {
        let actual_fmt = match report.info_plist_format {
            PlistFormat::Xml => "xml",
            PlistFormat::Binary => "binary",
        };
        ok &= actual_fmt == exp_fmt;
    }
    if let Some(exp_archs) = fixture.get("expected_archs").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_archs
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.architectures == exp;
    }
    if let Some(exp_fw) = fixture
        .get("expected_framework_count")
        .and_then(|v| v.as_u64())
    {
        ok &= report.frameworks.len() == exp_fw as usize;
    }
    if let Some(exp_ext) = fixture
        .get("expected_extension_count")
        .and_then(|v| v.as_u64())
    {
        ok &= report.extensions.len() == exp_ext as usize;
    }
    if let Some(exp_pm) = fixture
        .get("expected_has_app_privacy_manifest")
        .and_then(|v| v.as_bool())
    {
        ok &= report.has_app_privacy_manifest == exp_pm;
    }
    if let Some(exp_cats) = fixture
        .get("expected_size_categories")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report
            .size_breakdown
            .iter()
            .map(|c| c.category.as_str())
            .collect();
        for c in exp_cats.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing size category '{c}' in {actual:?}"));
            }
        }
    }
    if fixture
        .get("expected_compressed_lt_uncompressed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        ok &= report.total_compressed_bytes < report.total_uncompressed_bytes;
    }
    if let Some(exp_errs) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_errs.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing error '{c}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_warns) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        for c in exp_warns.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing warning '{c}' in {actual:?}"));
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_inspect_apk_detailed(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let min_target = fixture
        .get("min_target_sdk")
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_MIN_PLAY_TARGET_SDK as u64) as u32;
    let apk_bytes = build_synthetic_pass12_apk(&fixture["apk"]);
    let report = inspect_apk_detailed_bytes(&apk_bytes, min_target, ZipLimits::default())?;

    let mut ok = true;
    let mut notes = vec![format!(
        "valid={} pkg={:?} schemes={:?} abis={:?} errs={} warns={}",
        report.valid,
        report.package_name,
        report.signing.schemes,
        report.native_abis,
        report.errors.len(),
        report.warnings.len()
    )];

    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
            notes.push(format!(
                "valid={} != {exp_valid} errs={:?}",
                report.valid, report.errors
            ));
        }
    }
    if let Some(exp_pkg) = fixture.get("expected_package").and_then(|v| v.as_str()) {
        ok &= report.package_name.as_deref() == Some(exp_pkg);
    }
    if let Some(exp_schemes) = fixture.get("expected_schemes").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_schemes
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.signing.schemes == exp;
    }
    if let Some(exp_abis) = fixture
        .get("expected_native_abis")
        .and_then(|v| v.as_array())
    {
        let exp: Vec<String> = exp_abis
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.native_abis == exp;
    }
    if let Some(exp_64) = fixture
        .get("expected_has_64bit_abi")
        .and_then(|v| v.as_bool())
    {
        ok &= report.has_64bit_abi == exp_64;
    }
    if let Some(exp_dp) = fixture
        .get("expected_dangerous_permissions")
        .and_then(|v| v.as_array())
    {
        let exp: Vec<String> = exp_dp
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.dangerous_permissions == exp;
    }
    if let Some(exp_v1) = fixture
        .get("expected_v1_integrity_valid")
        .and_then(|v| v.as_bool())
    {
        ok &= report.signing.v1_integrity_valid == Some(exp_v1);
    }
    if let Some(exp_cats) = fixture
        .get("expected_size_categories")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report
            .size_breakdown
            .iter()
            .map(|c| c.category.as_str())
            .collect();
        for c in exp_cats.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing size category '{c}'"));
            }
        }
    }
    if let Some(exp_errs) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for c in exp_errs.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing error '{c}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_warns) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        for c in exp_warns.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing warning '{c}' in {actual:?}"));
            }
        }
    }
    if fixture
        .get("also_test_corrupt_axml")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let corrupt = build_synthetic_pass12_apk(&serde_json::json!({ "corrupt_axml": true }));
        ok &= inspect_apk_detailed_bytes(&corrupt, min_target, ZipLimits::default()).is_err();
    }

    Ok((ok, notes.join("; ")))
}

fn build_artifact_by_kind(
    kind: &str,
    spec: &serde_json::Value,
) -> Result<(String, Vec<u8>), Box<dyn std::error::Error>> {
    match kind {
        "ipa" => Ok(("app.ipa".to_string(), build_synthetic_pass12_ipa(spec)?)),
        "apk" => Ok(("app.apk".to_string(), build_synthetic_pass12_apk(spec))),
        "aab" => Ok(("app.aab".to_string(), build_synthetic_pass12_aab(spec))),
        other => Err(format!("unsupported build artifact kind '{other}'").into()),
    }
}

fn eval_diff_builds(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let old_kind = fixture["old_kind"].as_str().unwrap_or("apk");
    let new_kind = fixture["new_kind"].as_str().unwrap_or("apk");
    let (old_hint, old_bytes) = build_artifact_by_kind(old_kind, &fixture["old"])?;
    let (new_hint, new_bytes) = build_artifact_by_kind(new_kind, &fixture["new"])?;
    let opts: BuildDiffOptions = fixture
        .get("options")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();

    let res = diff_builds_bytes(
        &old_bytes,
        Some(&old_hint),
        &new_bytes,
        Some(&new_hint),
        &opts,
        ZipLimits::default(),
    );
    if fixture
        .get("expect_error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return Ok((
            res.is_err(),
            format!("mismatched_rejected={}", res.is_err()),
        ));
    }

    let report = res?;
    let mut ok = true;
    let mut notes = vec![format!(
        "passed={} kind={} delta={:+}B new_danger={:?} dropped_abis={:?} errs={} warns={}",
        report.passed,
        report.artifact_kind.as_str(),
        report.archive_delta_bytes,
        report.added_dangerous_permissions,
        report.dropped_abis,
        report.error_count,
        report.warning_count
    )];

    if let Some(exp_pass) = fixture.get("expected_passed").and_then(|v| v.as_bool()) {
        if report.passed != exp_pass {
            ok = false;
            notes.push(format!(
                "passed={} != {exp_pass} findings={:?}",
                report.passed, report.findings
            ));
        }
    }
    if fixture
        .get("expected_archive_delta_positive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        ok &= report.archive_delta_bytes > 0;
    }
    if fixture
        .get("expected_archive_delta_negative")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        ok &= report.archive_delta_bytes < 0;
    }
    if let Some(exp_min) = fixture
        .get("expected_min_os_or_sdk_changed")
        .and_then(|v| v.as_bool())
    {
        ok &= report.min_os_or_sdk_changed == exp_min;
    }
    if let Some(exp_dp) = fixture
        .get("expected_added_dangerous_permissions")
        .and_then(|v| v.as_array())
    {
        let exp: Vec<String> = exp_dp
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.added_dangerous_permissions == exp;
    }
    if let Some(exp_drop) = fixture
        .get("expected_dropped_abis")
        .and_then(|v| v.as_array())
    {
        let exp: Vec<String> = exp_drop
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.dropped_abis == exp;
    }
    if let Some(exp_add) = fixture
        .get("expected_added_abis")
        .and_then(|v| v.as_array())
    {
        let exp: Vec<String> = exp_add
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.added_abis == exp;
    }
    if let Some(exp_cats) = fixture
        .get("expected_component_categories")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report
            .component_diffs
            .iter()
            .map(|c| c.category.as_str())
            .collect();
        for c in exp_cats.iter().filter_map(|v| v.as_str()) {
            ok &= actual.contains(&c);
        }
    }
    if let Some(exp_errs) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.severity == fastlane_rs_core::ArtifactIssueSeverity::Error)
            .map(|f| f.code.as_str())
            .collect();
        for c in exp_errs.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing error '{c}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_warns) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.severity == fastlane_rs_core::ArtifactIssueSeverity::Warning)
            .map(|f| f.code.as_str())
            .collect();
        for c in exp_warns.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&c) {
                ok = false;
                notes.push(format!("missing warning '{c}' in {actual:?}"));
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_proguard_retrace(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if let Some(cases) = fixture
        .get("malformed_mapping_cases")
        .and_then(|v| v.as_array())
    {
        let mut rejected = 0usize;
        for c in cases.iter().filter_map(|v| v.as_str()) {
            if parse_proguard_mapping(c).is_err() {
                rejected += 1;
            }
        }
        let mut ok = !cases.is_empty() && rejected == cases.len();
        if fixture
            .get("empty_trace_test")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let empty_map = parse_proguard_mapping("# empty\n")?;
            let rep = retrace_stack_trace(&empty_map, "")?;
            ok &= rep.frames_total == 0 && rep.retraced_trace.is_empty();
        }
        return Ok((
            ok,
            format!("malformed_mapping_rejected={rejected}/{}", cases.len()),
        ));
    }

    let mapping_str = fixture["mapping"].as_str().unwrap_or("");
    let trace_str = fixture["trace"].as_str().unwrap_or("");
    let mapping = parse_proguard_mapping(mapping_str)?;
    let report = retrace_stack_trace(&mapping, trace_str)?;

    let mut ok = true;
    let mut notes = vec![format!(
        "classes={} frames={}/{} inlined={} ambig={} exc={}",
        report.mapping_summary.class_count,
        report.frames_mapped,
        report.frames_total,
        report.inline_frames_expanded,
        report.ambiguous_frames,
        report.exception_classes_mapped
    )];

    if let Some(c) = fixture.get("expected_compiler").and_then(|v| v.as_str()) {
        ok &= mapping.metadata.compiler.as_deref() == Some(c);
    }
    if let Some(api) = fixture.get("expected_min_api").and_then(|v| v.as_u64()) {
        ok &= mapping.metadata.min_api == Some(api as u32);
    }
    if let Some(mid) = fixture.get("expected_map_id").and_then(|v| v.as_str()) {
        ok &= mapping.metadata.pg_map_id.as_deref() == Some(mid);
    }
    if let Some(cc) = fixture.get("expected_class_count").and_then(|v| v.as_u64()) {
        ok &= report.mapping_summary.class_count == cc as usize;
    }
    if let Some(ft) = fixture
        .get("expected_frames_total")
        .and_then(|v| v.as_u64())
    {
        ok &= report.frames_total == ft as usize;
    }
    if let Some(fm) = fixture
        .get("expected_frames_mapped")
        .and_then(|v| v.as_u64())
    {
        ok &= report.frames_mapped == fm as usize;
    }
    if let Some(inl) = fixture
        .get("expected_inline_frames_expanded")
        .and_then(|v| v.as_u64())
    {
        ok &= report.inline_frames_expanded == inl as usize;
    }
    if let Some(amb) = fixture
        .get("expected_ambiguous_frames")
        .and_then(|v| v.as_u64())
    {
        ok &= report.ambiguous_frames == amb as usize;
    }
    if let Some(unm) = fixture
        .get("expected_unmapped_frames")
        .and_then(|v| v.as_u64())
    {
        ok &= report.unmapped_frames == unm as usize;
    }
    if let Some(exc) = fixture
        .get("expected_exception_classes_mapped")
        .and_then(|v| v.as_u64())
    {
        ok &= report.exception_classes_mapped == exc as usize;
    }
    if let Some(exact) = fixture
        .get("expected_exact_retraced")
        .and_then(|v| v.as_str())
    {
        if report.retraced_trace != exact {
            ok = false;
            notes.push(format!(
                "retraced mismatch:\ngot:\n{}\nexpected:\n{}",
                report.retraced_trace, exact
            ));
        }
    }
    if let Some(contains_arr) = fixture
        .get("expected_retraced_contains")
        .and_then(|v| v.as_array())
    {
        for needle in contains_arr.iter().filter_map(|v| v.as_str()) {
            if !report.retraced_trace.contains(needle) {
                ok = false;
                notes.push(format!("missing '{needle}' in retraced trace"));
            }
        }
    }
    if fixture
        .get("expected_first_frame_synthesized")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        ok &= report
            .frames
            .first()
            .and_then(|f| f.expanded_frames.first())
            .is_some_and(|rf| rf.synthesized);
    }
    if let Some(cls_map) = fixture.get("class_lookups").and_then(|v| v.as_object()) {
        for (obf, exp) in cls_map {
            ok &= mapping.retrace_class_name(obf) == exp.as_str();
        }
    }
    if let Some(flist) = fixture.get("field_lookups").and_then(|v| v.as_array()) {
        for item in flist {
            let obf_c = item["obf_class"].as_str().unwrap_or("");
            let obf_f = item["obf_field"].as_str().unwrap_or("");
            let exp = item["expected_orig"].as_str().unwrap_or("");
            let found = mapping.retrace_field_names(obf_c, obf_f);
            ok &= found.iter().any(|f| f.original_name == exp);
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_sarif_audit(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    if fixture
        .get("test_validator_rejections")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let base_findings = vec![UnifiedAuditFinding {
            domain: "apk".to_string(),
            rule_id: "APK_DEBUGGABLE_ENABLED".to_string(),
            level: SarifLevel::Error,
            uri: "app/release.apk".to_string(),
            line: Some(1),
            itms_code: None,
            message: "debuggable enabled".to_string(),
        }];
        let valid_log = build_sarif_2_1_0(&["apk".to_string()], &base_findings, false, None);
        let mut ok = validate_sarif_2_1_0(&valid_log).valid;

        let mut bad_ver = valid_log.clone();
        bad_ver.version = "1.0.0".to_string();
        ok &= !validate_sarif_2_1_0(&bad_ver).valid;

        let mut bad_idx = valid_log.clone();
        bad_idx.runs[0].results[0].rule_index = 99;
        ok &= !validate_sarif_2_1_0(&bad_idx).valid;

        let mut bad_rule = valid_log.clone();
        bad_rule.runs[0].results[0].rule_id = "DANGLING_RULE".to_string();
        ok &= !validate_sarif_2_1_0(&bad_rule).valid;

        let mut bad_uri = valid_log.clone();
        bad_uri.runs[0].results[0].locations[0]
            .physical_location
            .artifact_location
            .uri = "/etc/passwd".to_string();
        ok &= !validate_sarif_2_1_0(&bad_uri).valid;

        let mut bad_fp = valid_log;
        bad_fp.runs[0].results[0].partial_fingerprints.clear();
        ok &= !validate_sarif_2_1_0(&bad_fp).valid;

        return Ok((ok, "sarif_validator_rejections=5/5".to_string()));
    }

    if fixture
        .get("test_determinism_and_redaction")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let secret = fixture["registered_secret"]
            .as_str()
            .unwrap_or("super-secret-release-token-998877");
        let mut red = SecretRedactor::new();
        red.register_secret(secret);
        let findings_a = vec![
            UnifiedAuditFinding {
                domain: "signing".to_string(),
                rule_id: "SIGNING_PROFILE_EXPIRED".to_string(),
                level: SarifLevel::Error,
                uri: "certs/app.mobileprovision".to_string(),
                line: None,
                itms_code: None,
                message: format!("Profile expired while using token {secret}"),
            },
            UnifiedAuditFinding {
                domain: "apk".to_string(),
                rule_id: "APK_CLEARTEXT_TRAFFIC_ENABLED".to_string(),
                level: SarifLevel::Warning,
                uri: "build/app.apk".to_string(),
                line: None,
                itms_code: None,
                message: "Cleartext HTTP enabled".to_string(),
            },
        ];
        let mut findings_b = findings_a.clone();
        findings_b.reverse();
        let domains = vec!["apk".to_string(), "signing".to_string()];
        let log_a = build_sarif_2_1_0(&domains, &findings_a, false, Some(&red));
        let log_b = build_sarif_2_1_0(&domains, &findings_b, false, Some(&red));
        let json_a = serde_json::to_string_pretty(&log_a)?;
        let json_b = serde_json::to_string_pretty(&log_b)?;
        let ok = json_a == json_b
            && !json_a.contains(secret)
            && json_a.contains("[REDACTED]")
            && validate_sarif_2_1_0(&log_a).valid;
        return Ok((
            ok,
            "deterministic_sarif=true secret_redacted=true schema_2_1_0=valid".to_string(),
        ));
    }

    let mut input = UnifiedAuditInput {
        min_target_sdk: fixture
            .get("min_target_sdk")
            .and_then(|v| v.as_u64())
            .unwrap_or(DEFAULT_MIN_PLAY_TARGET_SDK as u64) as u32,
        fail_on_warnings: fixture
            .get("fail_on_warnings")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        ..UnifiedAuditInput::default()
    };

    if let Some(sp) = fixture.get("signing_profile") {
        let synth = build_synthetic_cms_mobileprovision(&sp["profile"])?;
        let target_val = &sp["target"];
        let target = SigningMatrixTarget {
            channel: DistributionChannel::parse_str(
                target_val
                    .get("channel")
                    .and_then(|v| v.as_str())
                    .unwrap_or("app-store"),
            )?,
            now_unix: target_val
                .get("now_unix")
                .and_then(|v| v.as_i64())
                .unwrap_or(1_780_272_000),
            bundle_id: target_val
                .get("bundle_id")
                .and_then(|v| v.as_str())
                .map(String::from),
            team_id: target_val
                .get("team_id")
                .and_then(|v| v.as_str())
                .map(String::from),
            require_explicit_app_id: target_val
                .get("require_explicit_app_id")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            ..SigningMatrixTarget::default()
        };
        input.signing_profile = Some((
            sp["path"]
                .as_str()
                .unwrap_or("AppStore.mobileprovision")
                .to_string(),
            synth.bytes,
            target,
        ));
    }

    if let Some(pm) = fixture.get("privacy_manifest") {
        input.privacy_manifest = Some((
            pm["path"]
                .as_str()
                .unwrap_or("PrivacyInfo.xcprivacy")
                .to_string(),
            pm["xml"].as_str().unwrap_or("").as_bytes().to_vec(),
        ));
    }

    if let Some(lfs) = fixture.get("lockfiles").and_then(|v| v.as_array()) {
        for lf in lfs {
            input.lockfiles.push((
                lf["path"]
                    .as_str()
                    .unwrap_or("Package.resolved")
                    .to_string(),
                lf["content"].as_str().unwrap_or("").to_string(),
            ));
        }
    }
    if let Some(dopts) = fixture.get("deps_options") {
        let mut opts = DependencyAuditOptions::default();
        if let Some(denied) = dopts.get("denied_licenses").and_then(|v| v.as_array()) {
            opts.deny_licenses = denied
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
        }
        if let Some(ov) = dopts.get("license_overrides").and_then(|v| v.as_object()) {
            for (k, v) in ov {
                if let Some(s) = v.as_str() {
                    opts.license_overrides.insert(k.clone(), s.to_string());
                }
            }
        }
        input.deps_options = opts;
    }

    if let Some(sk) = fixture.get("storekit") {
        let sk_json = serde_json::to_string(&sk["storekit"])?;
        input.storekit = Some((
            sk["path"].as_str().unwrap_or("App.storekit").to_string(),
            sk_json,
            StoreKitValidationOptions::default(),
        ));
    }

    if let Some(ios_sc) = fixture.get("ios_screenshots") {
        let assets = ios_sc["assets"]
            .as_array()
            .map(|a| build_synthetic_screenshot_map(a))
            .transpose()?
            .unwrap_or_default();
        let sc_opts: ScreenshotValidationOptions = ios_sc
            .get("options")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        input.ios_screenshots = Some((assets, sc_opts));
    }

    if let Some(ipa_obj) = fixture.get("ipa") {
        let ipa_bytes = build_synthetic_pass12_ipa(&ipa_obj["ipa"])?;
        input.ipa = Some((
            ipa_obj["path"]
                .as_str()
                .unwrap_or("build/App.ipa")
                .to_string(),
            ipa_bytes,
        ));
    }

    if let Some(apk_obj) = fixture.get("apk") {
        let apk_bytes = build_synthetic_pass12_apk(&apk_obj["apk"]);
        input.apk = Some((
            apk_obj["path"]
                .as_str()
                .unwrap_or("build/app.apk")
                .to_string(),
            apk_bytes,
        ));
    }

    if let Some(aab_obj) = fixture.get("aab") {
        let aab_bytes = build_synthetic_pass12_aab(&aab_obj["aab"]);
        let mut budget = AabBudgetOptions::default();
        if let Some(b) = aab_obj.get("budget") {
            if let Some(mb) = b.get("max_base_bytes").and_then(|v| v.as_u64()) {
                budget.max_base_bytes = mb as usize;
            }
            if let Some(mi) = b.get("max_install_time_bytes").and_then(|v| v.as_u64()) {
                budget.max_install_time_bytes = mi as usize;
            }
        }
        input.aab = Some((
            aab_obj["path"]
                .as_str()
                .unwrap_or("build/app.aab")
                .to_string(),
            aab_bytes,
            budget,
        ));
    }

    if let Some(bd) = fixture.get("build_diff") {
        let (_, old_bytes) =
            build_artifact_by_kind(bd["old_kind"].as_str().unwrap_or("apk"), &bd["old"])?;
        let (_, new_bytes) =
            build_artifact_by_kind(bd["new_kind"].as_str().unwrap_or("apk"), &bd["new"])?;
        let diff_opts: BuildDiffOptions = bd
            .get("options")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        input.build_diff = Some(BuildDiffAuditInput {
            old_name: bd["old_name"].as_str().unwrap_or("old.apk").to_string(),
            old_bytes,
            new_name: bd["new_name"].as_str().unwrap_or("new.apk").to_string(),
            new_bytes,
            options: diff_opts,
        });
    }

    if let Some(l10n_spec) = fixture.get("l10n") {
        let (cat, opts) = build_l10n_catalog_and_opts_from_json(l10n_spec)?;
        input.l10n = Some((cat, opts));
    }

    if let Some(dl_spec) = fixture.get("deeplinks") {
        input.deeplinks = Some(build_deeplink_input_from_json(dl_spec)?);
    }

    let report = run_unified_audit_in_memory(&input, None)?;
    let sarif_val = validate_sarif_2_1_0(&report.sarif);
    let mut ok = sarif_val.valid
        && report.sarif.version == SARIF_2_1_0_VERSION
        && report.sarif.schema == SARIF_2_1_0_SCHEMA;
    let mut notes =
        vec![format!(
        "passed={} domains={:?} errs={} warns={} sarif_rules={} sarif_results={} sarif_valid={}",
        report.passed,
        report.domains_checked,
        report.error_count,
        report.warning_count,
        report.sarif.runs.first().map(|r| r.tool.driver.rules.len()).unwrap_or(0),
        report.sarif.runs.first().map(|r| r.results.len()).unwrap_or(0),
        sarif_val.valid
    )];

    if let Some(exp_pass) = fixture.get("expected_passed").and_then(|v| v.as_bool()) {
        if report.passed != exp_pass {
            ok = false;
            notes.push(format!(
                "passed={} != {exp_pass} findings={:?}",
                report.passed, report.findings
            ));
        }
    }
    if let Some(exp_ec) = fixture.get("expected_error_count").and_then(|v| v.as_u64()) {
        ok &= report.error_count == exp_ec as usize;
    }
    if let Some(min_ec) = fixture.get("expected_min_errors").and_then(|v| v.as_u64()) {
        ok &= report.error_count >= min_ec as usize;
    }
    if let Some(exp_doms) = fixture.get("expected_domains").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_doms
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        ok &= report.domains_checked == exp;
    }
    if let Some(exp_rules) = fixture.get("expected_rule_ids").and_then(|v| v.as_array()) {
        let actual: Vec<&str> = report
            .sarif
            .runs
            .first()
            .map(|r| r.results.iter().map(|res| res.rule_id.as_str()).collect())
            .unwrap_or_default();
        for rid in exp_rules.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&rid) {
                ok = false;
                notes.push(format!("missing SARIF ruleId '{rid}' in {actual:?}"));
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_e2e_pass12(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut ok = true;
    let mut stages = Vec::new();
    if let Some(ipa_spec) = fixture.get("ipa_check") {
        let (p_ok, p_det) = eval_inspect_ipa_detailed(ipa_spec)?;
        ok &= p_ok;
        stages.push(format!("ipa({p_det})"));
    }
    if let Some(apk_spec) = fixture.get("apk_check") {
        let (a_ok, a_det) = eval_inspect_apk_detailed(apk_spec)?;
        ok &= a_ok;
        stages.push(format!("apk({a_det})"));
    }
    if let Some(diff_spec) = fixture.get("diff_check") {
        let (d_ok, d_det) = eval_diff_builds(diff_spec)?;
        ok &= d_ok;
        stages.push(format!("diff({d_det})"));
    }
    if let Some(rt_spec) = fixture.get("retrace_check") {
        let (r_ok, r_det) = eval_proguard_retrace(rt_spec)?;
        ok &= r_ok;
        stages.push(format!("retrace({r_det})"));
    }
    if let Some(au_spec) = fixture.get("audit_check") {
        let (s_ok, s_det) = eval_sarif_audit(au_spec)?;
        ok &= s_ok;
        stages.push(format!("sarif({s_det})"));
    }
    Ok((ok, stages.join(" -> ")))
}

// ===========================================================================
// Pass 13 Parity Evaluators
// (Mobile L10n Auditor & XLIFF 1.2 Exporter, AASA & assetlinks.json Verifier)
// ===========================================================================

fn build_l10n_catalog_and_opts_from_json(
    spec: &serde_json::Value,
) -> Result<(L10nCatalog, L10nAuditOptions), Box<dyn std::error::Error>> {
    let default_locale = spec
        .get("source_locale")
        .and_then(|v| v.as_str())
        .unwrap_or("en");
    let mut file_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    if let Some(files_obj) = spec.get("files").and_then(|v| v.as_object()) {
        for (path, val) in files_obj {
            let bytes = if let Some(s) = val.as_str() {
                s.as_bytes().to_vec()
            } else if let Some(obj) = val.as_object() {
                if let Some(text) = obj.get("utf16le").and_then(|v| v.as_str()) {
                    let mut buf = vec![0xFFu8, 0xFEu8];
                    for u in text.encode_utf16() {
                        buf.extend_from_slice(&u.to_le_bytes());
                    }
                    buf
                } else if let Some(text) = obj.get("utf16be").and_then(|v| v.as_str()) {
                    let mut buf = vec![0xFEu8, 0xFFu8];
                    for u in text.encode_utf16() {
                        buf.extend_from_slice(&u.to_be_bytes());
                    }
                    buf
                } else {
                    serde_json::to_vec(val)?
                }
            } else {
                serde_json::to_vec(val)?
            };
            file_map.insert(path.clone(), bytes);
        }
    }

    let catalog = load_l10n_from_map(&file_map, default_locale)?;
    let mut opts = L10nAuditOptions {
        source_locale: spec
            .get("source_locale")
            .and_then(|v| v.as_str())
            .map(String::from),
        required_locales: spec
            .get("required_locales")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        fail_on_warnings: spec
            .get("fail_on_warnings")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        ..L10nAuditOptions::default()
    };

    if let Some(rules) = spec.get("max_length_rules").and_then(|v| v.as_object()) {
        for (k, v) in rules {
            if let Some(n) = v.as_u64() {
                opts.max_length_rules.insert(k.clone(), n as usize);
            }
        }
    }
    if let Some(ios_meta_map) = spec.get("ios_metadata").and_then(|v| v.as_object()) {
        let mut m = BTreeMap::new();
        for (k, v) in ios_meta_map {
            if let Some(s) = v.as_str() {
                m.insert(k.clone(), s.to_string());
            }
        }
        opts.ios_metadata = Some(parse_ios_metadata_map(&m));
    }
    if let Some(and_meta_map) = spec.get("android_metadata").and_then(|v| v.as_object()) {
        let mut m = BTreeMap::new();
        for (k, v) in and_meta_map {
            if let Some(s) = v.as_str() {
                m.insert(k.clone(), s.to_string());
            }
        }
        opts.android_metadata = Some(parse_android_metadata_map(&m));
    }

    Ok((catalog, opts))
}

fn eval_l10n_audit(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Malformed parse-error suite mode
    if let Some(cases) = fixture
        .get("expect_parse_errors")
        .and_then(|v| v.as_array())
    {
        let mut ok = true;
        let mut rejected = 0usize;
        let mut errs = Vec::new();
        for (i, c) in cases.iter().enumerate() {
            let kind = c["format"].as_str().unwrap_or("");
            let content = c["content"].as_str().unwrap_or("");
            let res: Result<(), FastlaneError> = match kind {
                "ios_strings" => {
                    parse_ios_strings_bytes(content.as_bytes(), "en", "bad.strings").map(|_| ())
                }
                "ios_stringsdict" => {
                    parse_ios_stringsdict_bytes(content.as_bytes(), "en", "bad.stringsdict")
                        .map(|_| ())
                }
                "xcstrings" => parse_xcstrings(content, "bad.xcstrings").map(|_| ()),
                "android_xml" => {
                    parse_android_strings_xml(content, "en", "strings.xml").map(|_| ())
                }
                "xliff" => parse_xliff_1_2(content).map(|_| ()),
                other => return Err(format!("unknown malformed l10n format: {other}").into()),
            };
            match res {
                Err(FastlaneError::L10nError { .. }) => rejected += 1,
                Err(other) => {
                    ok = false;
                    errs.push(format!("case[{i}] wrong error variant: {other:?}"));
                }
                Ok(()) => {
                    ok = false;
                    errs.push(format!("case[{i}] ({kind}) unexpectedly succeeded"));
                }
            }
        }
        let detail = if errs.is_empty() {
            format!(
                "rejected={rejected}/{} typed L10nError cleanly",
                cases.len()
            )
        } else {
            errs.join("; ")
        };
        return Ok((ok, detail));
    }

    let (catalog, opts) = build_l10n_catalog_and_opts_from_json(fixture)?;
    let report = audit_l10n_catalog(&catalog, &opts);

    let mut ok = true;
    let mut notes = vec![format!(
        "passed={} src={} locales={:?} errs={} warns={}",
        report.passed,
        report.source_locale,
        report.locales_checked,
        report.error_count,
        report.warning_count
    )];

    if let Some(exp_passed) = fixture.get("expected_passed").and_then(|v| v.as_bool()) {
        if report.passed != exp_passed {
            ok = false;
            notes.push(format!(
                "passed={} != {exp_passed} errors={:?}",
                report.passed, report.errors
            ));
        }
    }
    if let Some(exp_ec) = fixture.get("expected_error_count").and_then(|v| v.as_u64()) {
        if report.error_count != exp_ec as usize {
            ok = false;
            notes.push(format!(
                "error_count={} != {exp_ec} ({:?})",
                report.error_count, report.errors
            ));
        }
    }
    if let Some(min_ec) = fixture.get("expected_min_errors").and_then(|v| v.as_u64()) {
        if report.error_count < min_ec as usize {
            ok = false;
            notes.push(format!("error_count={} < {min_ec}", report.error_count));
        }
    }
    if let Some(exp_wc) = fixture
        .get("expected_warning_count")
        .and_then(|v| v.as_u64())
    {
        if report.warning_count != exp_wc as usize {
            ok = false;
            notes.push(format!(
                "warning_count={} != {exp_wc} ({:?})",
                report.warning_count, report.warnings
            ));
        }
    }
    if let Some(min_wc) = fixture
        .get("expected_min_warnings")
        .and_then(|v| v.as_u64())
    {
        if report.warning_count < min_wc as usize {
            ok = false;
            notes.push(format!("warning_count={} < {min_wc}", report.warning_count));
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for code in exp_codes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&code) {
                ok = false;
                notes.push(format!("missing error code '{code}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_wcodes) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.warnings.iter().map(|e| e.code.as_str()).collect();
        for code in exp_wcodes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&code) {
                ok = false;
                notes.push(format!("missing warning code '{code}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_locs) = fixture.get("expected_locales").and_then(|v| v.as_array()) {
        let exp: Vec<String> = exp_locs
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        if report.locales_checked != exp {
            ok = false;
            notes.push(format!("locales={:?} != {exp:?}", report.locales_checked));
        }
    }
    if let Some(exp_vals) = fixture
        .get("expected_entry_values")
        .and_then(|v| v.as_object())
    {
        for (loc, kv_val) in exp_vals {
            if let Some(kv_obj) = kv_val.as_object() {
                for (k, v) in kv_obj {
                    let expected = v.as_str().unwrap_or("");
                    let actual = catalog
                        .locales
                        .get(loc)
                        .and_then(|m| m.get(k))
                        .map(|e| e.value.as_str());
                    if actual != Some(expected) {
                        ok = false;
                        notes.push(format!(
                            "entry {loc}:{k} actual={actual:?} != expected={expected:?}"
                        ));
                    }
                }
            }
        }
    }
    if fixture
        .get("check_sarif")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let sarif_a = l10n_report_to_sarif(&report, None);
        let sarif_b = l10n_report_to_sarif(&report, None);
        let s_val = validate_sarif_2_1_0(&sarif_a);
        let j_a = serde_json::to_string(&sarif_a)?;
        let j_b = serde_json::to_string(&sarif_b)?;
        let det_ok = j_a == j_b;
        ok &= s_val.valid && det_ok;
        notes.push(format!(
            "sarif_valid={} deterministic={det_ok}",
            s_val.valid
        ));
        if let Some(exp_rules) = fixture
            .get("expected_sarif_rules")
            .and_then(|v| v.as_array())
        {
            let actual: Vec<&str> = sarif_a
                .runs
                .first()
                .map(|r| r.results.iter().map(|res| res.rule_id.as_str()).collect())
                .unwrap_or_default();
            for rid in exp_rules.iter().filter_map(|v| v.as_str()) {
                if !actual.contains(&rid) {
                    ok = false;
                    notes.push(format!("missing SARIF rule '{rid}' in {actual:?}"));
                }
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_xliff_export(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (catalog, _opts) = build_l10n_catalog_and_opts_from_json(fixture)?;
    let target_language = fixture["target_language"]
        .as_str()
        .unwrap_or("fr")
        .to_string();
    let opts = XliffExportOptions {
        source_language: fixture
            .get("source_locale")
            .and_then(|v| v.as_str())
            .map(String::from),
        target_language,
        untranslated_only: fixture
            .get("untranslated_only")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        include_non_translatable: fixture
            .get("include_non_translatable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        tool_version: "0.2.0".to_string(),
    };

    let exp_a = export_xliff_1_2(&catalog, &opts)?;
    let exp_b = export_xliff_1_2(&catalog, &opts)?;
    let det_ok = exp_a.xml == exp_b.xml;
    let val_rep = validate_xliff_1_2(&exp_a.xml);
    let parsed = parse_xliff_1_2(&exp_a.xml)?;

    let mut ok = det_ok
        && val_rep.valid
        && parsed.version == "1.2"
        && parsed.xmlns.as_deref() == Some(XLIFF_1_2_NAMESPACE);
    let mut notes = vec![format!(
        "xliff_valid={} det={det_ok} files={} units={} translated={} needs_translation={}",
        val_rep.valid,
        exp_a.file_count,
        exp_a.trans_unit_count,
        exp_a.translated_count,
        exp_a.needs_translation_count
    )];

    if let Some(fc) = fixture.get("expected_file_count").and_then(|v| v.as_u64()) {
        ok &= exp_a.file_count == fc as usize;
    }
    if let Some(uc) = fixture
        .get("expected_trans_unit_count")
        .and_then(|v| v.as_u64())
    {
        if exp_a.trans_unit_count != uc as usize {
            ok = false;
            notes.push(format!(
                "trans_unit_count={} != {uc}",
                exp_a.trans_unit_count
            ));
        }
    }
    if let Some(tc) = fixture
        .get("expected_translated_count")
        .and_then(|v| v.as_u64())
    {
        ok &= exp_a.translated_count == tc as usize;
    }
    if let Some(nc) = fixture
        .get("expected_needs_translation_count")
        .and_then(|v| v.as_u64())
    {
        ok &= exp_a.needs_translation_count == nc as usize;
    }
    if let Some(exp_contains) = fixture
        .get("expected_xml_contains")
        .and_then(|v| v.as_array())
    {
        for needle in exp_contains.iter().filter_map(|v| v.as_str()) {
            if !exp_a.xml.contains(needle) {
                ok = false;
                notes.push(format!("XLIFF XML missing substring '{needle}'"));
            }
        }
    }
    if let Some(exp_units) = fixture.get("expected_units").and_then(|v| v.as_array()) {
        let all_units: Vec<_> = parsed
            .files
            .iter()
            .flat_map(|f| f.trans_units.iter())
            .collect();
        for eu in exp_units {
            let id = eu["id"].as_str().unwrap_or("");
            let Some(found) = all_units.iter().find(|u| u.id == id) else {
                ok = false;
                notes.push(format!("missing parsed XLIFF trans-unit '{id}'"));
                continue;
            };
            if let Some(src) = eu.get("source").and_then(|v| v.as_str()) {
                if found.source != src {
                    ok = false;
                    notes.push(format!("unit '{id}' source {:?} != {src:?}", found.source));
                }
            }
            if let Some(tgt) = eu.get("target").and_then(|v| v.as_str()) {
                if found.target.as_deref() != Some(tgt) {
                    ok = false;
                    notes.push(format!("unit '{id}' target {:?} != {tgt:?}", found.target));
                }
            }
            if let Some(st) = eu.get("target_state").and_then(|v| v.as_str()) {
                if found.target_state.as_deref() != Some(st) {
                    ok = false;
                    notes.push(format!(
                        "unit '{id}' state {:?} != {st:?}",
                        found.target_state
                    ));
                }
            }
            if let Some(nt) = eu.get("note").and_then(|v| v.as_str()) {
                if found.note.as_deref() != Some(nt) {
                    ok = false;
                    notes.push(format!("unit '{id}' note {:?} != {nt:?}", found.note));
                }
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn build_deeplink_input_from_json(
    spec: &serde_json::Value,
) -> Result<DeepLinkVerifyInput, Box<dyn std::error::Error>> {
    let mut input = DeepLinkVerifyInput {
        team_id: spec
            .get("team_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        bundle_id: spec
            .get("bundle_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        package_name: spec
            .get("package_name")
            .and_then(|v| v.as_str())
            .map(String::from),
        expected_domains: spec
            .get("expected_domains")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        expected_sha256_fingerprints: spec
            .get("expected_sha256_fingerprints")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        test_urls: spec
            .get("test_urls")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        fail_on_warnings: spec
            .get("fail_on_warnings")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        ..DeepLinkVerifyInput::default()
    };

    if let Some(aasa_val) = spec.get("aasa") {
        let mut bytes = if let Some(s) = aasa_val.as_str() {
            s.as_bytes().to_vec()
        } else {
            serde_json::to_vec(aasa_val)?
        };
        if let Some(pad_to) = spec.get("aasa_pad_to_bytes").and_then(|v| v.as_u64()) {
            let target = pad_to as usize;
            if bytes.len() < target {
                bytes.resize(target, b' ');
            }
        }
        let path = spec
            .get("aasa_path")
            .and_then(|v| v.as_str())
            .unwrap_or(".well-known/apple-app-site-association")
            .to_string();
        input.aasa_bytes = Some((path, bytes));
    }

    if let Some(al_val) = spec.get("assetlinks") {
        let bytes = if let Some(s) = al_val.as_str() {
            s.as_bytes().to_vec()
        } else {
            serde_json::to_vec(al_val)?
        };
        let path = spec
            .get("assetlinks_path")
            .and_then(|v| v.as_str())
            .unwrap_or(".well-known/assetlinks.json")
            .to_string();
        input.assetlinks_bytes = Some((path, bytes));
    }

    if let Some(prof_spec) = spec.get("profile") {
        let syn = build_synthetic_cms_mobileprovision(prof_spec)?;
        input.mobileprovision_bytes = Some(syn.bytes);
    }

    if let Some(ent_xml) = spec.get("entitlements_xml").and_then(|v| v.as_str()) {
        input.entitlements_bytes = Some(ent_xml.as_bytes().to_vec());
    }

    if let Some(info_xml) = spec.get("info_plist_xml").and_then(|v| v.as_str()) {
        input.info_plist_bytes = Some(info_xml.as_bytes().to_vec());
    } else if let Some(bplist_bid) = spec
        .get("info_plist_bplist_bundle_id")
        .and_then(|v| v.as_str())
    {
        let mut d = BTreeMap::new();
        d.insert(
            "CFBundleIdentifier".to_string(),
            PlistValue::String(bplist_bid.to_string()),
        );
        input.info_plist_bytes = Some(encode_bplist(&PlistValue::Dict(d))?);
    }

    if let Some(man_xml) = spec.get("android_manifest_xml").and_then(|v| v.as_str()) {
        input.android_manifest_xml = Some(("AndroidManifest.xml".to_string(), man_xml.to_string()));
    }

    Ok(input)
}

fn eval_deeplinks_verify(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Malformed parse-error suite mode
    if let Some(cases) = fixture
        .get("expect_parse_errors")
        .and_then(|v| v.as_array())
    {
        let mut ok = true;
        let mut rejected = 0usize;
        let mut errs = Vec::new();
        for (i, c) in cases.iter().enumerate() {
            let kind = c["format"].as_str().unwrap_or("");
            let content = c["content"].as_str().unwrap_or("");
            let res: Result<(), FastlaneError> = match kind {
                "aasa" => parse_aasa_bytes(content.as_bytes()).map(|_| ()),
                "assetlinks" => parse_assetlinks_bytes(content.as_bytes()).map(|_| ()),
                "android_manifest" => {
                    parse_android_manifest_deeplinks_xml(content, "AndroidManifest.xml").map(|_| ())
                }
                "test_url" => parse_deeplink_url(content).map(|_| ()),
                other => return Err(format!("unknown malformed deeplink format: {other}").into()),
            };
            match res {
                Err(FastlaneError::DeepLinkError { .. }) => rejected += 1,
                Err(other) => {
                    ok = false;
                    errs.push(format!("case[{i}] wrong error variant: {other:?}"));
                }
                Ok(()) => {
                    ok = false;
                    errs.push(format!("case[{i}] ({kind}) unexpectedly succeeded"));
                }
            }
        }
        let detail = if errs.is_empty() {
            format!(
                "rejected={rejected}/{} typed DeepLinkError cleanly",
                cases.len()
            )
        } else {
            errs.join("; ")
        };
        return Ok((ok, detail));
    }

    let input = build_deeplink_input_from_json(fixture)?;
    let report = verify_deeplinks_in_memory(&input)?;

    let mut ok = true;
    let mut notes = vec![format!(
        "passed={} errs={} warns={} urls={}",
        report.passed,
        report.error_count,
        report.warning_count,
        report.url_simulations.len()
    )];

    if let Some(exp_passed) = fixture.get("expected_passed").and_then(|v| v.as_bool()) {
        if report.passed != exp_passed {
            ok = false;
            notes.push(format!(
                "passed={} != {exp_passed} errors={:?} warnings={:?}",
                report.passed, report.errors, report.warnings
            ));
        }
    }
    if let Some(exp_ec) = fixture.get("expected_error_count").and_then(|v| v.as_u64()) {
        if report.error_count != exp_ec as usize {
            ok = false;
            notes.push(format!(
                "error_count={} != {exp_ec} ({:?})",
                report.error_count, report.errors
            ));
        }
    }
    if let Some(min_ec) = fixture.get("expected_min_errors").and_then(|v| v.as_u64()) {
        if report.error_count < min_ec as usize {
            ok = false;
            notes.push(format!("error_count={} < {min_ec}", report.error_count));
        }
    }
    if let Some(exp_wc) = fixture
        .get("expected_warning_count")
        .and_then(|v| v.as_u64())
    {
        if report.warning_count != exp_wc as usize {
            ok = false;
            notes.push(format!(
                "warning_count={} != {exp_wc} ({:?})",
                report.warning_count, report.warnings
            ));
        }
    }
    if let Some(exp_codes) = fixture
        .get("expected_error_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.errors.iter().map(|e| e.code.as_str()).collect();
        for code in exp_codes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&code) {
                ok = false;
                notes.push(format!("missing error code '{code}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_wcodes) = fixture
        .get("expected_warning_codes")
        .and_then(|v| v.as_array())
    {
        let actual: Vec<&str> = report.warnings.iter().map(|e| e.code.as_str()).collect();
        for code in exp_wcodes.iter().filter_map(|v| v.as_str()) {
            if !actual.contains(&code) {
                ok = false;
                notes.push(format!("missing warning code '{code}' in {actual:?}"));
            }
        }
    }
    if let Some(exp_sv) = fixture
        .get("expected_schema_version")
        .and_then(|v| v.as_str())
    {
        let actual = report
            .aasa
            .as_ref()
            .map(|a| a.schema_version_detected.as_str());
        if actual != Some(exp_sv) {
            ok = false;
            notes.push(format!("schema_version={actual:?} != {exp_sv:?}"));
        }
    }
    if let Some(exp_urls) = fixture
        .get("expected_url_matches")
        .and_then(|v| v.as_array())
    {
        for eu in exp_urls {
            let url = eu["url"].as_str().unwrap_or("");
            let Some(sim) = report.url_simulations.iter().find(|s| s.url == url) else {
                ok = false;
                notes.push(format!("missing URL simulation for '{url}'"));
                continue;
            };
            if let Some(ios_m) = eu.get("ios_matched").and_then(|v| v.as_bool()) {
                let act = sim.ios.as_ref().map(|r| r.matched);
                if act != Some(ios_m) {
                    ok = false;
                    notes.push(format!(
                        "url '{url}' ios_matched={act:?} != {ios_m} ({:?})",
                        sim.ios
                    ));
                }
            }
            if let Some(ios_ex) = eu.get("ios_excluded").and_then(|v| v.as_bool()) {
                let act = sim.ios.as_ref().map(|r| r.excluded_by_rule.is_some());
                if act != Some(ios_ex) {
                    ok = false;
                    notes.push(format!("url '{url}' ios_excluded={act:?} != {ios_ex}"));
                }
            }
            if let Some(exp_ids) = eu.get("ios_app_ids").and_then(|v| v.as_array()) {
                let exp: Vec<String> = exp_ids
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                let act = sim.ios.as_ref().map(|r| r.matched_app_ids.clone());
                if act.as_ref() != Some(&exp) {
                    ok = false;
                    notes.push(format!("url '{url}' ios_app_ids={act:?} != {exp:?}"));
                }
            }
            if let Some(and_m) = eu.get("android_matched").and_then(|v| v.as_bool()) {
                let act = sim.android.as_ref().map(|r| r.matched);
                if act != Some(and_m) {
                    ok = false;
                    notes.push(format!(
                        "url '{url}' android_matched={act:?} != {and_m} ({:?})",
                        sim.android
                    ));
                }
            }
            if let Some(and_v) = eu.get("android_verified").and_then(|v| v.as_bool()) {
                let act = sim.android.as_ref().map(|r| r.verified_app_link);
                if act != Some(and_v) {
                    ok = false;
                    notes.push(format!(
                        "url '{url}' android_verified={act:?} != {and_v} ({:?})",
                        sim.android
                    ));
                }
            }
            if let Some(and_act) = eu.get("android_activity").and_then(|v| v.as_str()) {
                let act = sim
                    .android
                    .as_ref()
                    .and_then(|r| r.matched_activity.as_deref());
                if act != Some(and_act) {
                    ok = false;
                    notes.push(format!(
                        "url '{url}' android_activity={act:?} != {and_act:?}"
                    ));
                }
            }
        }
    }
    if fixture
        .get("check_sarif")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let sarif = deeplinks_report_to_sarif(&report, None);
        let sv = validate_sarif_2_1_0(&sarif);
        ok &= sv.valid;
        notes.push(format!("sarif_valid={}", sv.valid));
    }

    Ok((ok, notes.join("; ")))
}

fn eval_e2e_pass13(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut ok = true;
    let mut stages = Vec::new();
    if let Some(l10n_spec) = fixture.get("l10n_check") {
        let (l_ok, l_det) = eval_l10n_audit(l10n_spec)?;
        ok &= l_ok;
        stages.push(format!("l10n({l_det})"));
    }
    if let Some(xliff_spec) = fixture.get("xliff_check") {
        let (x_ok, x_det) = eval_xliff_export(xliff_spec)?;
        ok &= x_ok;
        stages.push(format!("xliff({x_det})"));
    }
    if let Some(dl_spec) = fixture.get("deeplinks_check") {
        let (d_ok, d_det) = eval_deeplinks_verify(dl_spec)?;
        ok &= d_ok;
        stages.push(format!("deeplinks({d_det})"));
    }
    if let Some(au_spec) = fixture.get("audit_check") {
        let (s_ok, s_det) = eval_sarif_audit(au_spec)?;
        ok &= s_ok;
        stages.push(format!("sarif({s_det})"));
    }
    Ok((ok, stages.join(" -> ")))
}

fn run_verify(
    strict: bool,
    live_oracle: bool,
    write_outputs: bool,
    run_external_openssl: bool,
) -> Result<ParityReport, Box<dyn std::error::Error>> {
    let manifest_path = PathBuf::from("parity/manifest.json");
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut total_elapsed_us = 0u128;

    for c in &manifest.cases {
        let fixture_str = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
        let fixture: serde_json::Value = serde_json::from_str(&fixture_str)?;
        let t0 = Instant::now();
        let (ok, detail) = eval_fixture(fixture, run_external_openssl)?;
        let elapsed_us = t0.elapsed().as_micros();
        total_elapsed_us += elapsed_us;
        if ok {
            passed += 1;
        }
        results.push(CaseReport {
            id: c.id.clone(),
            category: c.category.clone().unwrap_or_else(|| "dsl".to_string()),
            description: c.description.clone(),
            passed: ok,
            elapsed_us,
            detail,
        });
    }

    let total = results.len();
    let pass_rate_pct = if total == 0 {
        100.0
    } else {
        (passed as f64) * 100.0 / (total as f64)
    };
    let report = ParityReport {
        repo: manifest.repo.clone(),
        upstream: manifest.upstream.clone(),
        passed,
        total,
        pass_rate_pct,
        total_elapsed_us,
        live_oracle,
        cases: results,
    };

    if write_outputs {
        fs::write(
            "parity/parity-report.json",
            serde_json::to_string_pretty(&report)?,
        )?;

        let mut md = format!(
            "# Parity Scoreboard — {}\n\nUpstream target: `{}`\n\n**Recorded Corpus Score:** `{}/{}` ({:.1}%) — Total eval time: `{:.2} ms`\n\n| Case | Category | Status | Time (us) | Detail |\n|---|---|---|---:|---|\n",
            report.repo,
            report.upstream,
            report.passed,
            report.total,
            report.pass_rate_pct,
            (report.total_elapsed_us as f64) / 1000.0
        );
        for c in &report.cases {
            let icon = if c.passed { "PASS" } else { "FAIL" };
            md.push_str(&format!(
                "| `{}` | `{}` | {icon} | {} | {} |\n",
                c.id,
                c.category,
                c.elapsed_us,
                c.detail.replace('|', "\\|")
            ));
        }
        fs::write("PARITY.md", md)?;
        println!(
            "Parity: {}/{} ({:.1}%) in {:.2} ms",
            report.passed,
            report.total,
            report.pass_rate_pct,
            (report.total_elapsed_us as f64) / 1000.0
        );
    }

    if strict && passed != total {
        return Err(format!("parity gate failed: {}/{}", passed, total).into());
    }
    Ok(report)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Verify {
            strict,
            live_oracle,
        } => {
            let _ = run_verify(strict, live_oracle, true, true)?;
            Ok(())
        }
        Command::Bench => {
            // Measure pure Fastfile parse throughput + full parity corpus iterations
            let sample_ff =
                fs::read_to_string("parity/fixtures/03_ios_multi_lane_private_hooks.json")?;
            let sample_json: serde_json::Value = serde_json::from_str(&sample_ff)?;
            let ff_src = sample_json["fastfile"].as_str().unwrap_or("");
            let t_parse = Instant::now();
            for _ in 0..10_000 {
                let _ = parse_fastfile(ff_src)?;
            }
            let parse_ms = t_parse.elapsed().as_secs_f64() * 1000.0;
            println!(
                "10,000 Fastfile parses completed in {parse_ms:.2} ms ({:.2} us/parse)",
                (parse_ms * 1000.0) / 10_000.0
            );

            let t0 = Instant::now();
            let mut last_total = 0usize;
            let iters = 25;
            for _ in 0..iters {
                let r = run_verify(true, false, false, false)?;
                last_total = r.total;
            }
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{iters} full parity iterations ({last_total} fixtures/iter, including real ES256/RS256 signing, PBKDF2-SHA256 AES-256-CBC, and stateful TCP/HTTP mock servers) completed in {elapsed_ms:.2} ms ({:.2} ms/iter)",
                elapsed_ms / (iters as f64)
            );
            Ok(())
        }
    }
}

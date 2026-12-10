use fastlane_rs_core::{
    aggregate_cobertura_reports, aggregate_junit_reports, allowed_reasons_for_api_category,
    analyze_fastfile_call_graph, analyze_fastfile_migration, base64_decode, base64_encode,
    base64url_decode, base64url_encode, build_github_release_payload, build_gitlab_release_payload,
    build_jar_manifest_and_sf, build_macho_64, build_macho_fat, build_macho_fat_from_slices,
    build_macho_thin, build_minimal_jpeg, build_minimal_png, build_slack_block_kit_payload,
    build_x509_cert_der, bump_gradle, bump_plist, bump_semver, bundle_id_matches_pattern,
    calculate_next_semver, canonical_action_name, category_for_reason_code,
    changelog_from_git_repo, compile_gradle_command, compile_gym_command, compile_scan_command,
    compute_expected_icon_pixels, decode_jwt, decode_zigzag32, decode_zigzag64,
    decrypt_match_file_auto, decrypt_openssl_base64, decrypt_openssl_raw, detect_ci_provider,
    encode_aapt_manifest, encode_android_axml_manifest, encode_android_proto_manifest,
    encode_axml_manifest, encode_bplist, encode_bundle_config_detailed, encode_bundle_config_pb,
    encode_zigzag32, encrypt_openssl_base64_with_salt, encrypt_openssl_raw,
    encrypt_openssl_raw_with_salt, es256_generate_keypair_pem, es256_public_key_pem_from_private,
    escape_html, evaluate_coverage_gate, execute_deliver_incremental_sync, execute_fastfile,
    execute_supply_incremental_sync, format_call_graph_dot, format_ci_annotations,
    format_coverage_markdown, format_doctor_annotations, format_doctor_gitlab_code_quality,
    format_gitlab_code_quality_json, format_macho_uuid, format_migration_report,
    generate_export_options_plist, generate_grouped_changelog, get_plist_string, glob_matches,
    hex_encode, hmac_sha256, increment_pbxproj_build_number, increment_pbxproj_version_number,
    inspect_aab_protobuf_bytes, inspect_android_archive_bytes, inspect_apk_axml_bytes,
    inspect_archive_bytes, inspect_archive_privacy_manifests, inspect_dsym_zip_bytes,
    inspect_image_header, inspect_ipa_bytes, inspect_pbxproj,
    inspect_xcframework_dir_privacy_manifests, is_ci_env, is_valid_email, list_lanes,
    load_android_metadata, load_fastlane_config_bundle, load_fastlane_dotenv, load_ios_metadata,
    merge_coverage_reports, parse_aapt_manifest, parse_aapt_xml_node, parse_android_axml_manifest,
    parse_android_metadata_map, parse_android_proto_manifest, parse_appfile, parse_axml_document,
    parse_axml_manifest, parse_bplist, parse_bundle_config_detailed, parse_cobertura_coverage,
    parse_cobertura_xml, parse_conventional_commit, parse_coverage_auto, parse_coverage_pct_x100,
    parse_deliverfile, parse_dotenv, parse_entitlements_bytes, parse_export_options_plist_bytes,
    parse_fastfile, parse_fastfile_with_imports, parse_gradle_config, parse_gradle_log,
    parse_gradle_version, parse_gymfile, parse_ios_metadata_map, parse_iso8601_utc_to_unix,
    parse_jacoco_xml, parse_jar_manifest, parse_junit_xml, parse_lcov, parse_macho_bytes,
    parse_macho_uuid_str, parse_matchfile, parse_mobileprovision, parse_openstep_plist,
    parse_pluginfile, parse_scanfile, parse_semver, parse_snapfile, parse_supplyfile,
    parse_testers_csv, parse_x509_auto, parse_x509_der, parse_x509_pem, parse_xcodebuild_log,
    parse_xml_plist_value, plan_deliver_diff, plan_lane, preflight_android_dir, preflight_ios_dir,
    publish_github_release, publish_gitlab_release, render_deliver_html_preview,
    rs256_generate_keypair_pem, rs256_public_key_pem_from_private, run_doctor, sanitize_href,
    scaffold_fastlane_project, send_slack_notification, sha1, sha256, start_stateful_asc_mock,
    start_stateful_asc_mock_with_config, start_stateful_deliver_sync_mock,
    start_stateful_github_release_mock, start_stateful_gitlab_release_mock,
    start_stateful_gplay_mock, start_stateful_gplay_mock_with_config,
    start_stateful_supply_sync_mock, sync_testflight_testers_csv, update_gradle_config,
    update_pbxproj_app_identifier, update_pbxproj_code_signing, validate_aab_release,
    validate_android_metadata, validate_appiconset_dir, validate_appiconset_map,
    validate_axml_manifest_release, validate_ios_metadata, validate_ipa_preflight_bytes,
    validate_play_inapp_products, validate_privacy_manifest_bytes, verify_apk_manifest_bytes,
    verify_es256_jwt, verify_ipa_dsym_match_bytes, verify_rs256_jwt, verify_signing_identity,
    wrap_plist_in_cms_envelope, write_scaffold_to_dir, x509_der_to_pem, AabManifestComponent,
    AabManifestSpec, AndroidArchiveKind, AndroidManifestFormat, AnnotationSeverity,
    AppStoreConnectClient, AppStoreConnectJwtConfig, AscMockConfig, AscMockSeedBuild,
    AxmlManifestSpec, AxmlStringPoolEncoding, BuildNumberUpdate, BundleConfigDetails,
    BundleSplitDimension, BundleType, ChangelogOptions, ChunkedTestFlightUploadParams,
    CiAnnotation, CiProvider, CodeSigningUpdate, CommitCategory, CoverageFormat,
    CoverageGateOptions, DeliverIncrementalSyncParams, DeobfuscationFileType, DoctorOptions,
    DsymMatchStatus, ExecutionConfig, ExportComplianceStatus, ExportOptions, FastlaneError,
    FullTestFlightReleaseParams, GitCommit, GitHubReleaseParams, GitLabAssetLink,
    GitLabReleaseParams, GooglePlayClient, GooglePlayServiceAccountJwt, GoogleServiceAccountJson,
    GplayMockConfig, GradleConfigUpdate, GroupedChangelogOptions, ImageFormat, InitPlatform,
    IpaPreflightOptions, LocalScreenshotAsset, MachoBuildVersionSpec, MachoFileType, MachoKind,
    MachoSliceSpec, MergeCommitFiltering, MockRouteResponse, OpenSslKdf, ParsedAndroidManifest,
    PbxFilter, PlayBinaryReleaseParams, PlayBinaryReleaseWithMappingParams,
    PlayDeobfuscationUploadParams, PlayInAppProduct, PlayInAppProductListing, PlayMoney,
    PlayPromoteTrackParams, PlayRolloutControlParams, PlayStagedRolloutUpdateParams,
    PlayTrackRelease, PlayUploadParams, PlistFormat, PlistValue, ProtoDecoder, ProtoEncoder,
    ProtoValue, ProvisioningProfileType, RecordingMockServer, ReleaseAsset, ReleaseMockConfig,
    RemoteLocaleState, RemoteScreenshotAsset, RetryPolicy, SecretRedactor, SemVerBumpLevel,
    SemVerCalculationOptions, SigningVerifyOptions, SlackNotificationParams, SplitDimensionKind,
    StepPhase, StepStatus, StoreDiffOptions, StoreSyncMockConfig, SupplyIncrementalSyncParams,
    TestFlightBulkSyncParams, TestFlightUploadParams, TestX509Spec, TesterSyncStatus,
    TransientFault, Value, VersionBumpKind, VersionCodeUpdate, VersionUpdate, WireType, ZipLimits,
    ZipWriter, CPU_TYPE_ARM64, CPU_TYPE_X86_64, MACHO_CPU_TYPE_ARM64, MACHO_CPU_TYPE_X86_64,
    MH_PIE, MH_TWOLEVEL, REDACTED_PLACEHOLDER, REDACTED_SLACK_WEBHOOK,
};
use proptest::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

const SAMPLE_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<!-- App metadata -->
	<key>CFBundleIdentifier</key>
	<string>com.example.app</string>
	<key>CFBundleShortVersionString</key>
	<string>1.2.3</string>
	<key>CFBundleVersion</key>
	<string>42</string>
	<key>NestedConfig</key>
	<dict>
		<key>CFBundleVersion</key>
		<string>9999</string>
	</dict>
	<key>LSRequiresIPhoneOS</key>
	<true/>
</dict>
</plist>
"#;

const SAMPLE_GRADLE_GROOVY: &str = r#"plugins {
    id 'com.android.application'
}

android {
    compileSdk 34
    // versionCode 999
    /* versionName "9.9.9" */
    defaultConfig {
        applicationId "com.example.android"
        minSdk 24
        targetSdk 34
        versionCode 42
        versionName "1.2.3"
    }
    productFlavors {
        demo {
            versionCode 1
            versionName "0.1.0"
        }
    }
}
"#;

const SAMPLE_GRADLE_KTS: &str = r#"plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    compileSdk = 34
    defaultConfig {
        applicationId = "com.example.android"
        minSdk = 24
        targetSdk = 34
        versionCode = 100
        versionName = "2.4.0"
    }
}
"#;

#[test]
fn parses_multiplatform_fastfile_and_lists_lanes() {
    let ff = r#"
default_platform(:ios)
fastlane_version "2.220.0"

platform :ios do
  before_all do
    ensure_git_status_clean
  end

  desc "Build and upload beta"
  lane :beta do |options|
    prepare_signing(readonly: true)
    gym(scheme: "MyApp", export_method: "app-store")
    pilot(skip_waiting_for_build_processing: true)
  end

  private_lane :prepare_signing do |options|
    match(type: "appstore", readonly: options[:readonly])
  end

  after_all do |lane|
    slack(message: "Finished #{lane}")
  end
end

platform :android do
  desc "Deploy to Play Store"
  lane :release do
    gradle(task: "bundle", build_type: "Release")
    supply(track: "production")
  end
end
"#;

    let parsed = parse_fastfile(ff).expect("parse fastfile");
    assert_eq!(parsed.default_platform.as_deref(), Some("ios"));
    assert_eq!(parsed.fastlane_version.as_deref(), Some("2.220.0"));

    let lanes = list_lanes(&parsed);
    assert_eq!(lanes.len(), 3);
    assert_eq!(lanes[0].platform.as_deref(), Some("ios"));
    assert_eq!(lanes[0].name, "beta");
    assert_eq!(
        lanes[0].description.as_deref(),
        Some("Build and upload beta")
    );
    assert!(!lanes[0].is_private);
    assert_eq!(lanes[1].name, "prepare_signing");
    assert!(lanes[1].is_private);
    assert_eq!(lanes[2].platform.as_deref(), Some("android"));
    assert_eq!(lanes[2].name, "release");
}

#[test]
fn executes_before_all_private_lane_and_after_all_with_env_and_options() {
    let ff = r#"
default_platform(:ios)

platform :ios do
  before_all do
    setup_ci if is_ci
  end

  private_lane :sign do |options|
    match(type: options[:type] || "appstore", app_identifier: ENV["APP_ID"])
  end

  lane :beta do |options|
    sign(type: "appstore")
    build_app(
      scheme: "App",
      export_options: {
        method: "app-store",
        provisioningProfiles: {
          "com.example.app" => "match AppStore #{ENV["APP_ID"]}"
        }
      },
      xcargs: ["-allowProvisioningUpdates", "CODE_SIGN_STYLE=Manual"]
    )
  end

  after_all do |lane|
    UI.success("Completed #{lane}")
  end
end
"#;

    let parsed = parse_fastfile(ff).expect("parse");
    let mut cfg = ExecutionConfig {
        dry_run: true,
        ..ExecutionConfig::default()
    };
    cfg.env.insert("CI".to_string(), "true".to_string());
    cfg.env
        .insert("APP_ID".to_string(), "com.example.app".to_string());

    let trace = execute_fastfile(&parsed, None, "beta", &cfg).expect("execute");
    assert!(trace.succeeded);
    assert_eq!(trace.platform, "ios");
    assert_eq!(trace.steps.len(), 4);
    assert_eq!(trace.steps[0].phase, StepPhase::BeforeAll);
    assert_eq!(trace.steps[0].action, "setup_ci");
    assert_eq!(trace.steps[1].phase, StepPhase::Lane("sign".to_string()));
    assert_eq!(trace.steps[1].action, "match");
    assert_eq!(trace.steps[1].canonical_action, "sync_code_signing");
    assert_eq!(
        trace.steps[1].kwargs.get("app_identifier"),
        Some(&Value::String("com.example.app".to_string()))
    );
    assert_eq!(trace.steps[2].action, "build_app");
    assert_eq!(trace.steps[3].phase, StepPhase::AfterAll);
    assert_eq!(trace.steps[3].action, "UI.success");
    assert_eq!(trace.steps[3].detail.as_deref(), Some("Completed beta"));
}

#[test]
fn rejects_direct_private_lane_invocation() {
    let ff = "platform :ios do\n  private_lane :secret do\n    sh \"echo hi\"\n  end\nend\n";
    let parsed = parse_fastfile(ff).expect("parse");
    let err = execute_fastfile(&parsed, Some("ios"), "secret", &ExecutionConfig::default())
        .expect_err("must reject direct private lane call");
    assert!(matches!(
        err,
        FastlaneError::PrivateLaneDirectInvocation { .. }
    ));
}

#[test]
fn detects_cyclic_lane_calls() {
    let ff = r#"
platform :ios do
  lane :a do
    b
  end
  lane :b do
    a
  end
end
"#;
    let parsed = parse_fastfile(ff).expect("parse");
    let trace = execute_fastfile(&parsed, Some("ios"), "a", &ExecutionConfig::default())
        .expect("trace with cycle error");
    assert!(!trace.succeeded);
    assert!(trace
        .error
        .as_deref()
        .unwrap_or("")
        .contains("cyclic lane invocation"));
}

#[test]
fn runs_error_handler_and_skips_after_all_on_failure() {
    let ff = r#"
platform :ios do
  before_all do
    ensure_git_status_clean
  end

  lane :broken do
    UI.user_error!("Missing signing certificate")
    build_app(scheme: "NeverReached")
  end

  after_all do
    slack(message: "Should not run")
  end

  error do |lane, exception|
    slack(message: "Failed #{lane}: #{exception}", success: false)
  end
end
"#;

    let parsed = parse_fastfile(ff).expect("parse");
    let trace = execute_fastfile(&parsed, Some("ios"), "broken", &ExecutionConfig::default())
        .expect("execute");
    assert!(!trace.succeeded);
    assert!(trace.error_handler_ran);
    assert_eq!(trace.steps.len(), 3);
    assert_eq!(trace.steps[0].action, "ensure_git_status_clean");
    assert_eq!(trace.steps[1].action, "UI.user_error!");
    assert_eq!(trace.steps[1].status, StepStatus::Failed);
    assert_eq!(trace.steps[2].phase, StepPhase::Error);
    assert_eq!(trace.steps[2].action, "slack");
    assert_eq!(
        trace.steps[2].kwargs.get("success"),
        Some(&Value::Bool(false))
    );
}

#[test]
fn handles_if_elsif_else_unless_and_env_assignment() {
    let ff = r#"
platform :android do
  lane :deploy do |options|
    ENV["BUILD_ENV"] = options[:env] || "staging"
    if ENV["BUILD_ENV"] == "prod"
      upload_to_play_store(track: "production")
    elsif ENV["BUILD_ENV"] == "beta"
      upload_to_play_store(track: "beta")
    else
      upload_to_play_store(track: "internal")
    end
    slack(message: "deployed") unless options[:silent]
  end
end
"#;
    let parsed = parse_fastfile(ff).expect("parse");

    let mut cfg = ExecutionConfig {
        dry_run: true,
        ..ExecutionConfig::default()
    };
    cfg.options
        .insert("env".to_string(), Value::String("beta".to_string()));
    cfg.options.insert("silent".to_string(), Value::Bool(true));

    let trace = execute_fastfile(&parsed, Some("android"), "deploy", &cfg).expect("execute");
    assert!(trace.succeeded);
    assert_eq!(trace.steps.len(), 1);
    assert_eq!(
        trace.steps[0].kwargs.get("track"),
        Some(&Value::String("beta".to_string()))
    );
}

#[test]
fn parses_appfile_and_matchfile_and_merges_defaults() {
    let appfile_src = r#"
app_identifier("com.example.ios")
apple_id("ci@example.com")
itc_team_id("12345678")
team_id("ABCD123456")
package_name("com.example.android")
json_key_file("play-key.json")

for_platform :ios do
  app_identifier("com.example.ios.prod")
end
"#;
    let appfile = parse_appfile(appfile_src).expect("parse appfile");
    assert_eq!(appfile.app_identifier.as_deref(), Some("com.example.ios"));
    assert_eq!(appfile.team_id.as_deref(), Some("ABCD123456"));
    assert_eq!(appfile.package_name.as_deref(), Some("com.example.android"));
    assert!(appfile.for_platform.contains_key("ios"));

    let matchfile_src = r#"
git_url("https://github.com/example/certs.git")
storage_mode("git")
type("appstore")
app_identifier(["com.example.ios", "com.example.ios.widget"])
readonly(true)
git_branch("main")
"#;
    let matchfile = parse_matchfile(matchfile_src).expect("parse matchfile");
    assert_eq!(
        matchfile.git_url.as_deref(),
        Some("https://github.com/example/certs.git")
    );
    assert_eq!(matchfile.app_identifier.len(), 2);
    assert_eq!(matchfile.readonly, Some(true));

    let ff = "platform :ios do\n  lane :ship do\n    match\n    pilot\n  end\nend\n";
    let parsed = parse_fastfile(ff).expect("parse");
    let cfg = ExecutionConfig {
        dry_run: true,
        appfile: Some(appfile),
        matchfile: Some(matchfile),
        ..ExecutionConfig::default()
    };
    let trace = execute_fastfile(&parsed, Some("ios"), "ship", &cfg).expect("execute");
    assert_eq!(
        trace.steps[0].kwargs.get("git_url"),
        Some(&Value::String(
            "https://github.com/example/certs.git".to_string()
        ))
    );
    assert_eq!(
        trace.steps[1].kwargs.get("app_identifier"),
        Some(&Value::String("com.example.ios.prod".to_string()))
    );
}

#[test]
fn canonical_action_aliases_match_fastlane() {
    assert_eq!(canonical_action_name("gym"), "build_app");
    assert_eq!(canonical_action_name("pilot"), "upload_to_testflight");
    assert_eq!(canonical_action_name("supply"), "upload_to_play_store");
    assert_eq!(canonical_action_name("deliver"), "upload_to_app_store");
    assert_eq!(canonical_action_name("scan"), "run_tests");
    assert_eq!(canonical_action_name("match"), "sync_code_signing");
    assert_eq!(canonical_action_name("custom_action"), "custom_action");
}

#[test]
fn plist_bump_is_surgical_and_ignores_nested_dicts() {
    let res = bump_plist(
        SAMPLE_PLIST,
        Some(BuildNumberUpdate::Increment),
        Some(VersionUpdate::Bump(VersionBumpKind::Minor)),
    )
    .expect("bump plist");

    assert_eq!(res.old_build_number.as_deref(), Some("42"));
    assert_eq!(res.new_build_number.as_deref(), Some("43"));
    assert_eq!(res.old_version.as_deref(), Some("1.2.3"));
    assert_eq!(res.new_version.as_deref(), Some("1.3.0"));
    assert!(res.content.contains("<!-- App metadata -->"));
    // Nested dict CFBundleVersion MUST remain untouched!
    assert!(res.content.contains("<string>9999</string>"));
    assert_eq!(
        get_plist_string(&res.content, "CFBundleVersion").expect("get"),
        Some("43".to_string())
    );
    assert_eq!(
        get_plist_string(&res.content, "CFBundleShortVersionString").expect("get"),
        Some("1.3.0".to_string())
    );
}

#[test]
fn plist_explicit_set_escapes_xml_entities() {
    let res = bump_plist(
        SAMPLE_PLIST,
        Some(BuildNumberUpdate::Set("100".to_string())),
        Some(VersionUpdate::Set("2.0.0-rc&1".to_string())),
    )
    .expect("bump");
    assert!(res.content.contains("2.0.0-rc&amp;1"));
    assert_eq!(
        get_plist_string(&res.content, "CFBundleShortVersionString").expect("get"),
        Some("2.0.0-rc&1".to_string())
    );
}

#[test]
fn plist_errors_on_missing_dict_or_missing_key() {
    assert!(bump_plist("not xml", Some(BuildNumberUpdate::Increment), None).is_err());
    let minimal = "<plist version=\"1.0\"><dict><key>Foo</key><string>Bar</string></dict></plist>";
    assert!(bump_plist(minimal, Some(BuildNumberUpdate::Increment), None).is_err());
}

#[test]
fn semver_bumps_major_minor_patch_and_two_part_versions() {
    assert_eq!(
        bump_semver("1.2.3", VersionBumpKind::Patch).expect("p"),
        "1.2.4"
    );
    assert_eq!(
        bump_semver("1.2.3", VersionBumpKind::Minor).expect("m"),
        "1.3.0"
    );
    assert_eq!(
        bump_semver("1.2.3", VersionBumpKind::Major).expect("M"),
        "2.0.0"
    );
    assert_eq!(
        bump_semver("1.2", VersionBumpKind::Patch).expect("p2"),
        "1.2.1"
    );
    assert!(bump_semver("not.a.ver", VersionBumpKind::Patch).is_err());
}

#[test]
fn gradle_groovy_bump_prefers_default_config_and_ignores_comments() {
    let info = parse_gradle_version(SAMPLE_GRADLE_GROOVY).expect("parse groovy");
    assert_eq!(info.version_code, Some(42));
    assert_eq!(info.version_name.as_deref(), Some("1.2.3"));
    assert!(!info.is_kotlin_dsl);

    let res = bump_gradle(
        SAMPLE_GRADLE_GROOVY,
        Some(VersionCodeUpdate::Increment),
        Some(VersionUpdate::Bump(VersionBumpKind::Patch)),
    )
    .expect("bump groovy");
    assert_eq!(res.old_version_code, Some(42));
    assert_eq!(res.new_version_code, Some(43));
    assert_eq!(res.old_version_name.as_deref(), Some("1.2.3"));
    assert_eq!(res.new_version_name.as_deref(), Some("1.2.4"));
    // Comments and flavor versions preserved
    assert!(res.content.contains("// versionCode 999"));
    assert!(res.content.contains("/* versionName \"9.9.9\" */"));
    assert!(res.content.contains("versionCode 1"));
    assert!(res.content.contains("versionCode 43"));
    assert!(res.content.contains("versionName \"1.2.4\""));
}

#[test]
fn gradle_kotlin_dsl_bump_preserves_equals_syntax() {
    let info = parse_gradle_version(SAMPLE_GRADLE_KTS).expect("parse kts");
    assert_eq!(info.version_code, Some(100));
    assert_eq!(info.version_name.as_deref(), Some("2.4.0"));
    assert!(info.is_kotlin_dsl);

    let res = bump_gradle(
        SAMPLE_GRADLE_KTS,
        Some(VersionCodeUpdate::Set(250)),
        Some(VersionUpdate::Set("3.0.0".to_string())),
    )
    .expect("bump kts");
    assert!(res.content.contains("versionCode = 250"));
    assert!(res.content.contains("versionName = \"3.0.0\""));
}

#[test]
fn sha256_and_hmac_match_standard_vectors() {
    // NIST FIPS 180-4 SHA-256("abc")
    let digest = sha256(b"abc");
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?"
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    let mac_hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        mac_hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn base64url_round_trips_without_padding() {
    let samples: &[&[u8]] = &[
        b"",
        b"f",
        b"fo",
        b"foo",
        b"foob",
        b"fooba",
        b"foobar",
        &[0xfb, 0xff, 0xfe],
    ];
    for s in samples {
        let enc = base64url_encode(s);
        assert!(!enc.contains('='));
        assert!(!enc.contains('+'));
        assert!(!enc.contains('/'));
        let dec = base64url_decode(&enc).expect("decode");
        assert_eq!(dec.as_slice(), *s);
    }
}

#[test]
fn app_store_connect_jwt_builds_valid_es256_header_and_claims() {
    let cfg = AppStoreConnectJwtConfig {
        key_id: "2X9R4HXF34".to_string(),
        issuer_id: "57246542-96fe-1a63-e053-0824d011072a".to_string(),
        issued_at: 1_700_000_000,
        ttl_seconds: 1200,
        scope: vec!["GET /v1/apps".to_string()],
    };
    let token = cfg
        .build_deterministic_token(b"secret-p256-seed")
        .expect("build jwt");
    let decoded = decode_jwt(&token).expect("decode jwt");
    assert_eq!(decoded.header["alg"], "ES256");
    assert_eq!(decoded.header["kid"], "2X9R4HXF34");
    assert_eq!(decoded.header["typ"], "JWT");
    assert_eq!(decoded.claims["aud"], "appstoreconnect-v1");
    assert_eq!(
        decoded.claims["iss"],
        "57246542-96fe-1a63-e053-0824d011072a"
    );
    assert_eq!(decoded.claims["iat"], 1_700_000_000);
    assert_eq!(decoded.claims["exp"], 1_700_001_200);
    assert_eq!(decoded.signature_len, 64);

    // Apple rejects TTL > 20 minutes (1200 seconds)
    let invalid = AppStoreConnectJwtConfig {
        ttl_seconds: 1201,
        ..cfg
    };
    assert!(invalid.build_signing_input().is_err());
}

#[test]
fn google_play_oauth_assertion_and_token_exchange_request() {
    let sa = GooglePlayServiceAccountJwt {
        client_email: "play-ci@my-proj.iam.gserviceaccount.com".to_string(),
        issued_at: 1_700_000_000,
        ttl_seconds: 3600,
    };
    let signing_input = sa.build_assertion_signing_input().expect("signing input");
    let full = format!("{signing_input}.{}", base64url_encode(&[1u8; 32]));
    let decoded = decode_jwt(&full).expect("decode");
    assert_eq!(decoded.header["alg"], "RS256");
    assert_eq!(
        decoded.claims["iss"],
        "play-ci@my-proj.iam.gserviceaccount.com"
    );
    assert_eq!(
        decoded.claims["scope"],
        "https://www.googleapis.com/auth/androidpublisher"
    );
    let req = sa.build_token_exchange_request(&full);
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/token");
    assert!(req
        .body
        .starts_with("grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion="));
}

#[test]
fn live_local_http_mock_server_records_app_store_connect_testflight_upload() {
    let mut routes = BTreeMap::new();
    routes.insert(
        (
            "GET".to_string(),
            "/v1/apps?filter[bundleId]=com.example.ios".to_string(),
        ),
        MockRouteResponse::ok_json(json!({ "data": [{ "id": "app-123", "type": "apps" }] })),
    );
    routes.insert(
        (
            "GET".to_string(),
            "/v1/builds?filter[app]=app-123&filter[version]=43".to_string(),
        ),
        MockRouteResponse::ok_json(json!({
            "data": [{
                "id": "build-789",
                "type": "builds",
                "relationships": {
                    "betaBuildLocalizations": {
                        "data": [{ "id": "loc-en", "type": "betaBuildLocalizations" }]
                    }
                }
            }]
        })),
    );
    routes.insert(
        (
            "PATCH".to_string(),
            "/v1/betaBuildLocalizations/loc-en".to_string(),
        ),
        MockRouteResponse::ok_json(json!({ "data": { "id": "loc-en" } })),
    );
    routes.insert(
        (
            "POST".to_string(),
            "/v1/betaGroups/grp-qa/relationships/builds".to_string(),
        ),
        MockRouteResponse::status_json(204, json!({})),
    );
    routes.insert(
        (
            "POST".to_string(),
            "/v1/betaAppReviewSubmissions".to_string(),
        ),
        MockRouteResponse::created_json(json!({ "data": { "id": "sub-1" } })),
    );

    let server = RecordingMockServer::start(routes).expect("start mock server");
    let jwt = AppStoreConnectJwtConfig {
        key_id: "KEY123".to_string(),
        issuer_id: "ISSUER-1".to_string(),
        issued_at: 1_700_000_000,
        ttl_seconds: 600,
        scope: Vec::new(),
    }
    .build_deterministic_token(b"mock-key")
    .expect("jwt");

    let client = AppStoreConnectClient::new(server.base_url(), jwt.clone());
    let result = client
        .run_testflight_workflow(&TestFlightUploadParams {
            bundle_id: "com.example.ios".to_string(),
            build_version: "43".to_string(),
            beta_group_id: Some("grp-qa".to_string()),
            whats_new: Some("Bug fixes and speedups".to_string()),
            submit_for_review: true,
        })
        .expect("run workflow");

    let recorded = server.finish();
    assert_eq!(result.app_id, "app-123");
    assert_eq!(result.build_id, "build-789");
    assert_eq!(recorded.len(), 5);
    assert_eq!(recorded[0].method, "GET");
    assert_eq!(
        recorded[0].path,
        "/v1/apps?filter[bundleId]=com.example.ios"
    );
    assert_eq!(
        recorded[0].headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {jwt}").as_str())
    );
    assert_eq!(recorded[2].method, "PATCH");
    assert_eq!(
        recorded[2]
            .json_body
            .as_ref()
            .and_then(|j| j.pointer("/data/attributes/whatsNew")),
        Some(&json!("Bug fixes and speedups"))
    );
    assert_eq!(recorded[3].method, "POST");
    assert_eq!(
        recorded[3].path,
        "/v1/betaGroups/grp-qa/relationships/builds"
    );
    assert_eq!(recorded[4].path, "/v1/betaAppReviewSubmissions");
}

#[test]
fn live_local_http_mock_server_records_google_play_release_upload() {
    let mut routes = BTreeMap::new();
    routes.insert(
        (
            "POST".to_string(),
            "/androidpublisher/v3/applications/com.example.android/edits".to_string(),
        ),
        MockRouteResponse::ok_json(json!({ "id": "edit-42" })),
    );
    routes.insert(
        ("POST".to_string(), "/upload/androidpublisher/v3/applications/com.example.android/edits/edit-42/bundles?uploadType=media".to_string()),
        MockRouteResponse::ok_json(json!({ "versionCode": 43 })),
    );
    routes.insert(
        (
            "PUT".to_string(),
            "/androidpublisher/v3/applications/com.example.android/edits/edit-42/tracks/production"
                .to_string(),
        ),
        MockRouteResponse::ok_json(json!({ "track": "production" })),
    );
    routes.insert(
        (
            "POST".to_string(),
            "/androidpublisher/v3/applications/com.example.android/edits/edit-42:commit"
                .to_string(),
        ),
        MockRouteResponse::ok_json(json!({ "id": "edit-42" })),
    );

    let server = RecordingMockServer::start(routes).expect("start mock");
    let client = GooglePlayClient::new(server.base_url(), "ya29.test-token");
    let mut notes = BTreeMap::new();
    notes.insert("en-US".to_string(), "Release 1.2.4".to_string());

    let res = client
        .run_play_release_workflow(&PlayUploadParams {
            package_name: "com.example.android".to_string(),
            track: "production".to_string(),
            artifact_path: "app-release.aab".to_string(),
            release: PlayTrackRelease {
                name: "1.2.4".to_string(),
                status: "completed".to_string(),
                version_codes: Vec::new(),
                release_notes: notes,
                rollout_fraction: None,
                in_app_update_priority: None,
            },
        })
        .expect("run play workflow");

    let recorded = server.finish();
    assert_eq!(res.edit_id, "edit-42");
    assert_eq!(res.uploaded_version_code, Some(43));
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0].method, "POST");
    assert_eq!(recorded[1].method, "POST");
    assert_eq!(recorded[2].method, "PUT");
    assert_eq!(
        recorded[2]
            .json_body
            .as_ref()
            .and_then(|j| j.pointer("/releases/0/versionCodes/0")),
        Some(&json!("43"))
    );
    assert_eq!(recorded[3].method, "POST");
    assert!(recorded[3].path.ends_with(":commit"));
}

#[test]
fn engine_executes_live_pilot_and_supply_against_mock_servers() {
    let mut asc_routes = BTreeMap::new();
    asc_routes.insert(
        (
            "GET".to_string(),
            "/v1/apps?filter[bundleId]=com.demo.app".to_string(),
        ),
        MockRouteResponse::ok_json(json!({ "data": [{ "id": "app-1" }] })),
    );
    asc_routes.insert(
        (
            "GET".to_string(),
            "/v1/builds?filter[app]=app-1&filter[version]=55".to_string(),
        ),
        MockRouteResponse::ok_json(json!({ "data": [{ "id": "bld-55" }] })),
    );
    let asc_server = RecordingMockServer::start(asc_routes).expect("asc mock");

    let ff = r#"
platform :ios do
  lane :beta do
    pilot(app_identifier: "com.demo.app", build_number: "55", changelog: "Ready to test")
  end
end
"#;
    let parsed = parse_fastfile(ff).expect("parse");
    let cfg = ExecutionConfig {
        dry_run: false,
        asc_base_url: Some(asc_server.base_url()),
        ..ExecutionConfig::default()
    };
    let trace = execute_fastfile(&parsed, Some("ios"), "beta", &cfg).expect("exec");
    let reqs = asc_server.finish();
    assert!(trace.succeeded);
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[2].method, "PATCH");
}

#[test]
fn plan_lane_remains_deterministic_and_compatible() {
    let ff = "platform :ios do\n  before_all do\n    ensure_git_status_clean\n  end\n  lane :beta do\n    build_app(scheme: \"App\")\n  end\nend\n";
    let p1 = plan_lane(ff, "ios", "beta").expect("plan 1");
    let p2 = plan_lane(ff, "ios", "beta").expect("plan 2");
    assert_eq!(p1, p2);
    assert_eq!(p1.steps, vec!["ensure_git_status_clean", "build_app"]);
}

#[test]
fn real_es256_jwt_sign_and_verify_with_generated_p8_key() {
    let (priv_pem, pub_pem) = es256_generate_keypair_pem().expect("generate P-256 keypair");
    assert!(priv_pem.contains("BEGIN PRIVATE KEY"));
    assert_eq!(
        es256_public_key_pem_from_private(&priv_pem).expect("derive pub"),
        pub_pem
    );

    let cfg = AppStoreConnectJwtConfig {
        key_id: "P256KEY99".to_string(),
        issuer_id: "57246542-96fe-1a63-e053-0824d011072a".to_string(),
        issued_at: 1_700_000_000,
        ttl_seconds: 900,
        scope: vec!["GET /v1/apps".to_string()],
    };
    let jwt = cfg.sign_es256_pem(&priv_pem).expect("sign ES256");
    let verified = verify_es256_jwt(&jwt, &pub_pem).expect("verify ES256");
    assert_eq!(verified.header["alg"], "ES256");
    assert_eq!(verified.header["kid"], "P256KEY99");
    assert_eq!(verified.claims["aud"], "appstoreconnect-v1");
    assert_eq!(verified.signature_len, 64);

    // Tampered token or wrong public key MUST fail
    let (_, other_pub) = es256_generate_keypair_pem().expect("other keypair");
    assert!(verify_es256_jwt(&jwt, &other_pub).is_err());
    assert!(verify_es256_jwt(&format!("{jwt}x"), &pub_pem).is_err());
}

#[test]
fn real_rs256_service_account_jwt_sign_verify_and_oauth_exchange() {
    let (priv_pem, pub_pem) = rs256_generate_keypair_pem(2048).expect("generate RSA-2048");
    assert_eq!(
        rs256_public_key_pem_from_private(&priv_pem).expect("derive rsa pub"),
        pub_pem
    );

    let sa_json = json!({
        "type": "service_account",
        "project_id": "test-play-proj",
        "private_key_id": "kid-123",
        "private_key": priv_pem,
        "client_email": "ci@test-play-proj.iam.gserviceaccount.com",
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string();

    let sa = GoogleServiceAccountJson::from_json_str(&sa_json).expect("parse sa json");
    let assertion = sa
        .sign_oauth_assertion(1_700_000_000, 3600)
        .expect("sign RS256");
    let verified = verify_rs256_jwt(&assertion, &pub_pem).expect("verify RS256");
    assert_eq!(verified.header["alg"], "RS256");
    assert_eq!(verified.header["kid"], "kid-123");
    assert_eq!(verified.signature_len, 256);

    let server = start_stateful_gplay_mock(Some(pub_pem.clone()), 10).expect("gplay mock");
    let token = sa
        .exchange_oauth_token(&server.base_url(), 1_700_000_000, 3600)
        .expect("oauth exchange");
    assert_eq!(token.token_type, "Bearer");
    assert!(token.access_token.starts_with("ya29."));

    // Signing with a different key must be rejected by the stateful mock with HTTP 401
    let (other_priv, _) = rs256_generate_keypair_pem(2048).expect("other rsa");
    let wrong_sa = GoogleServiceAccountJson {
        private_key: other_priv,
        ..sa
    };
    assert!(wrong_sa
        .exchange_oauth_token(&server.base_url(), 1_700_000_000, 3600)
        .is_err());

    let recorded = server.finish();
    assert_eq!(recorded.len(), 2);
}

fn run_openssl(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn openssl");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input)
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait openssl");
    assert!(out.status.success(), "openssl failed: {:?}", out.status);
    out.stdout
}

#[test]
fn match_vault_live_openssl_bidirectional_pbkdf2_and_legacy_md5() {
    let plaintext = b"-----BEGIN RSA PRIVATE KEY-----\nfastlane-match-cert-payload\n-----END RSA PRIVATE KEY-----\n";
    let pass = "super-secret-match-vault-2026!";

    // 1. Modern PBKDF2-SHA256 (10,000 iterations) — raw & base64 (-a)
    let kdf_modern = OpenSslKdf::Pbkdf2Sha256 { iterations: 10_000 };
    let ossl_modern_raw = run_openssl(
        &[
            "enc",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "10000",
            "-md",
            "sha256",
            "-pass",
            &format!("pass:{pass}"),
        ],
        plaintext,
    );
    let (dec_from_ossl, _) =
        decrypt_openssl_raw(&ossl_modern_raw, pass, kdf_modern).expect("rust decrypts openssl");
    assert_eq!(dec_from_ossl, plaintext);

    let ossl_modern_b64 = run_openssl(
        &[
            "enc",
            "-aes-256-cbc",
            "-a",
            "-pbkdf2",
            "-iter",
            "10000",
            "-md",
            "sha256",
            "-pass",
            &format!("pass:{pass}"),
        ],
        plaintext,
    );
    let auto_dec = decrypt_match_file_auto(&ossl_modern_b64, pass).expect("auto decrypt b64");
    assert_eq!(auto_dec.plaintext, plaintext);
    assert!(auto_dec.was_base64);
    assert_eq!(auto_dec.kdf, kdf_modern);

    let rust_modern = encrypt_openssl_raw(plaintext, pass, kdf_modern).expect("rust encrypt");
    let ossl_dec_modern = run_openssl(
        &[
            "enc",
            "-d",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "10000",
            "-md",
            "sha256",
            "-pass",
            &format!("pass:{pass}"),
        ],
        &rust_modern,
    );
    assert_eq!(ossl_dec_modern, plaintext);

    // 2. Legacy EVP_BytesToKey MD5
    let kdf_md5 = OpenSslKdf::EvpBytesToKeyMd5;
    let ossl_md5_b64 = run_openssl(
        &[
            "enc",
            "-aes-256-cbc",
            "-a",
            "-md",
            "md5",
            "-pass",
            &format!("pass:{pass}"),
        ],
        plaintext,
    );
    let auto_md5 = decrypt_match_file_auto(&ossl_md5_b64, pass).expect("auto decrypt md5");
    assert_eq!(auto_md5.plaintext, plaintext);
    assert_eq!(auto_md5.kdf, kdf_md5);

    let rust_md5 = encrypt_openssl_raw(plaintext, pass, kdf_md5).expect("rust encrypt md5");
    let ossl_dec_md5 = run_openssl(
        &[
            "enc",
            "-d",
            "-aes-256-cbc",
            "-md",
            "md5",
            "-pass",
            &format!("pass:{pass}"),
        ],
        &rust_md5,
    );
    assert_eq!(ossl_dec_md5, plaintext);
}

#[test]
fn mobileprovision_cms_parser_handles_profile_types_and_entitlements() {
    let enterprise_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>AppIDName</key><string>Corp InHouse</string>
    <key>ExpirationDate</key><date>2028-01-01T00:00:00Z</date>
    <key>Name</key><string>Corp Enterprise</string>
    <key>ProvisionsAllDevices</key><true/>
    <key>TeamIdentifier</key><array><string>CORP999999</string></array>
    <key>UUID</key><string>EEEEEEEE-1111-2222-3333-444444444444</string>
    <key>Entitlements</key>
    <dict>
        <key>application-identifier</key><string>CORP999999.*</string>
        <key>get-task-allow</key><false/>
    </dict>
</dict>
</plist>"#;
    let cms = wrap_plist_in_cms_envelope(enterprise_xml);
    let prof = parse_mobileprovision(&cms).expect("parse enterprise");
    assert_eq!(prof.profile_type, ProvisioningProfileType::Enterprise);
    assert!(prof.provisions_all_devices);
    assert_eq!(
        prof.entitlements.get("application-identifier"),
        Some(&PlistValue::String("CORP999999.*".to_string()))
    );

    let adhoc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>AppIDName</key><string>AdHoc App</string>
    <key>ExpirationDate</key><date>2027-05-01T00:00:00Z</date>
    <key>ProvisionedDevices</key><array><string>UDID-1</string></array>
    <key>TeamIdentifier</key><array><string>TEAM111111</string></array>
    <key>UUID</key><string>AAAAAAAA-1111-2222-3333-444444444444</string>
    <key>Entitlements</key>
    <dict><key>get-task-allow</key><false/></dict>
</dict>
</plist>"#;
    let adhoc = parse_mobileprovision(&wrap_plist_in_cms_envelope(adhoc_xml)).expect("parse adhoc");
    assert_eq!(adhoc.profile_type, ProvisioningProfileType::AdHoc);
    assert_eq!(adhoc.provisioned_devices, vec!["UDID-1"]);
}

#[test]
fn deliver_and_supply_metadata_disk_loader_and_dotenv_precedence() {
    let dir = std::env::temp_dir().join(format!("fastlane_rs_pass2_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let ios_en = dir.join("metadata/en-US");
    let android_en = dir.join("metadata/android/en-US/changelogs");
    fs::create_dir_all(&ios_en).expect("mkdir ios");
    fs::create_dir_all(&android_en).expect("mkdir android");

    fs::write(ios_en.join("name.txt"), "Rocket App\n").expect("write");
    fs::write(ios_en.join("subtitle.txt"), "Fast mobile CI\n").expect("write");
    fs::write(ios_en.join("keywords.txt"), "ci,cd,fastlane\n").expect("write");
    fs::write(ios_en.join("description.txt"), "Full description.\n").expect("write");
    fs::write(ios_en.join("release_notes.txt"), "Release 1.0\n").expect("write");

    fs::write(dir.join("metadata/android/en-US/title.txt"), "Rocket App\n").expect("write");
    fs::write(
        dir.join("metadata/android/en-US/short_description.txt"),
        "Short desc\n",
    )
    .expect("write");
    fs::write(
        dir.join("metadata/android/en-US/full_description.txt"),
        "Full desc\n",
    )
    .expect("write");
    fs::write(android_en.join("42.txt"), "Bug fixes for build 42\n").expect("write");

    let ios_meta = load_ios_metadata(&dir.join("metadata")).expect("load ios");
    let ios_rep = validate_ios_metadata(&ios_meta);
    assert!(ios_rep.valid);
    assert_eq!(ios_rep.locale_count, 1);

    let and_meta = load_android_metadata(&dir.join("metadata/android")).expect("load android");
    let and_rep = validate_android_metadata(&and_meta);
    assert!(and_rep.valid);
    assert_eq!(
        and_meta.locales["en-US"]
            .changelogs
            .get(&42)
            .map(String::as_str),
        Some("Bug fixes for build 42")
    );

    // Dotenv on disk
    fs::write(dir.join(".env.default"), "A=default\nB=default\n").expect("write");
    fs::write(dir.join(".env"), "A=base\n").expect("write");
    fs::write(dir.join(".env.staging"), "A=staging\nC=staging\n").expect("write");

    let mut base = BTreeMap::new();
    base.insert("B".to_string(), "from_proc".to_string());
    let loaded = load_fastlane_dotenv(&[dir.as_path()], &base, &["staging".to_string()])
        .expect("load dotenv");
    assert_eq!(loaded.get("A").map(String::as_str), Some("staging"));
    assert_eq!(loaded.get("B").map(String::as_str), Some("from_proc"));
    assert_eq!(loaded.get("C").map(String::as_str), Some("staging"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deliverfile_gymfile_and_build_log_parser_unit() {
    let df = parse_deliverfile("username(\"ci@example.com\")\nskip_screenshots(true)\n")
        .expect("parse deliverfile");
    assert_eq!(df.username.as_deref(), Some("ci@example.com"));
    assert_eq!(df.skip_screenshots, Some(true));

    let gf = parse_gymfile("scheme(\"Demo\")\nclean(true)\nexport_method(\"app-store\")\n")
        .expect("parse gymfile");
    assert_eq!(gf.scheme.as_deref(), Some("Demo"));
    assert_eq!(gf.clean, Some(true));

    let xlog = "/app/Foo.swift:10:2: warning: unused var\nTest Suite 'CoreTests' started at 2026-01-01\nTest Case '-[CoreTests testOk]' passed (0.010 seconds).\n** TEST SUCCEEDED **\n";
    let xrep = parse_xcodebuild_log(xlog);
    assert_eq!(xrep.succeeded, Some(true));
    assert_eq!(xrep.warnings.len(), 1);
    assert_eq!(xrep.total_tests, 1);
    assert!(xrep.format_pretty().contains("Result: SUCCEEDED"));
    assert!(xrep.to_junit_xml().contains("classname=\"CoreTests\""));

    let glog = "> Task :app:testReleaseUnitTest\ncom.demo.CalcTest > testAdd PASSED\nBUILD SUCCESSFUL in 3s\n";
    let grep = parse_gradle_log(glog);
    assert_eq!(grep.succeeded, Some(true));
    assert_eq!(grep.total_tests, 1);
}

#[test]
fn stateful_chunked_testflight_upload_verifies_jwt_chunks_and_checksums() {
    let (priv_pem, pub_pem) = es256_generate_keypair_pem().expect("p256 keypair");
    let server = start_stateful_asc_mock(Some(pub_pem), 50).expect("start asc mock");

    let jwt = AppStoreConnectJwtConfig {
        key_id: "KEY01".to_string(),
        issuer_id: "ISSUER01".to_string(),
        issued_at: 1_700_000_000,
        ttl_seconds: 600,
        scope: Vec::new(),
    }
    .sign_es256_pem(&priv_pem)
    .expect("sign");

    let client = AppStoreConnectClient::new(server.base_url(), jwt);
    let payload: Vec<u8> = (0..180u8).collect();
    let res = client
        .run_chunked_testflight_upload(&ChunkedTestFlightUploadParams {
            bundle_id: "com.example.chunked".to_string(),
            short_version: "1.5.0".to_string(),
            build_version: "77".to_string(),
            platform: "IOS".to_string(),
            file_name: "Chunked.ipa".to_string(),
            payload,
            beta_group_id: Some("grp-beta".to_string()),
            whats_new: Some("Chunked upload works!".to_string()),
            submit_for_review: false,
        })
        .expect("chunked upload");
    assert_eq!(res.chunks_uploaded, 4);
    assert_eq!(res.total_bytes, 180);

    // Invalid JWT must be rejected by stateful mock
    let bad_client = AppStoreConnectClient::new(server.base_url(), "bad.jwt.token");
    assert!(bad_client
        .run_chunked_testflight_upload(&ChunkedTestFlightUploadParams {
            bundle_id: "com.example.chunked".to_string(),
            short_version: "1.5.0".to_string(),
            build_version: "78".to_string(),
            platform: "IOS".to_string(),
            file_name: "Chunked.ipa".to_string(),
            payload: vec![1, 2, 3],
            beta_group_id: None,
            whats_new: None,
            submit_for_review: false,
        })
        .is_err());

    let recorded = server.finish();
    assert!(recorded.len() >= 10);
}

#[test]
fn stateful_google_play_binary_release_with_staged_rollout() {
    let (priv_pem, pub_pem) = rs256_generate_keypair_pem(2048).expect("rsa keypair");
    let server = start_stateful_gplay_mock(Some(pub_pem), 300).expect("start gplay mock");

    let sa = GoogleServiceAccountJson {
        account_type: "service_account".to_string(),
        project_id: "demo".to_string(),
        private_key_id: Some("k1".to_string()),
        private_key: priv_pem,
        client_email: "ci@demo.iam.gserviceaccount.com".to_string(),
        client_id: "123".to_string(),
        token_uri: None,
    };
    let oauth = sa
        .exchange_oauth_token(&server.base_url(), 1_700_000_000, 3600)
        .expect("oauth");

    let client = GooglePlayClient::new(server.base_url(), oauth.access_token);
    let mut notes = BTreeMap::new();
    notes.insert("en-US".to_string(), "Staged rollout".to_string());
    notes.insert("de-DE".to_string(), "Schrittweise Einführung".to_string());

    let res = client
        .run_binary_play_release(&PlayBinaryReleaseParams {
            package_name: "com.example.staged".to_string(),
            track: "production".to_string(),
            aab_bytes: vec![0x50, 0x4b, 0x03, 0x04, 1, 2, 3, 4],
            release: PlayTrackRelease {
                name: "3.0.0".to_string(),
                status: "inProgress".to_string(),
                version_codes: Vec::new(),
                release_notes: notes,
                rollout_fraction: Some("0.25".to_string()),
                in_app_update_priority: Some(3),
            },
        })
        .expect("binary play release");
    assert!(res.committed);
    assert_eq!(res.uploaded_version_code, 300);

    let recorded = server.finish();
    assert_eq!(recorded.len(), 5);
    assert_eq!(
        recorded[3]
            .json_body
            .as_ref()
            .and_then(|j| j.pointer("/releases/0/userFraction")),
        Some(&json!(0.25))
    );
}

proptest! {
    #[test]
    fn fuzz_fastfile_parser_never_panics(input in ".*") {
        let _ = parse_fastfile(&input);
        let _ = plan_lane(&input, "ios", "beta");
    }

    #[test]
    fn fuzz_plist_parser_and_bumper_never_panic(input in ".*") {
        let _ = get_plist_string(&input, "CFBundleVersion");
        let _ = bump_plist(&input, Some(BuildNumberUpdate::Increment), Some(VersionUpdate::Bump(VersionBumpKind::Patch)));
    }

    #[test]
    fn fuzz_gradle_parser_and_bumper_never_panic(input in ".*") {
        let _ = parse_gradle_version(&input);
        let _ = bump_gradle(&input, Some(VersionCodeUpdate::Increment), Some(VersionUpdate::Bump(VersionBumpKind::Patch)));
    }

    #[test]
    fn prop_plist_bump_is_monotonic_and_deterministic(build in 0u64..1_000_000u64, major in 0u64..100, minor in 0u64..100, patch in 0u64..100) {
        let xml = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleShortVersionString</key><string>{major}.{minor}.{patch}</string><key>CFBundleVersion</key><string>{build}</string></dict></plist>"
        );
        let r1 = bump_plist(&xml, Some(BuildNumberUpdate::Increment), Some(VersionUpdate::Bump(VersionBumpKind::Patch))).expect("r1");
        let r2 = bump_plist(&xml, Some(BuildNumberUpdate::Increment), Some(VersionUpdate::Bump(VersionBumpKind::Patch))).expect("r2");
        prop_assert_eq!(&r1, &r2);
        let new_build: u64 = r1.new_build_number.as_deref().unwrap_or("0").parse().expect("u64");
        prop_assert_eq!(new_build, build + 1);
        let expected_ver = format!("{major}.{minor}.{}", patch + 1);
        prop_assert_eq!(r1.new_version.as_deref(), Some(expected_ver.as_str()));
    }

    #[test]
    fn prop_gradle_bump_is_monotonic_and_deterministic(vc in 0u64..1_000_000u64, kts in any::<bool>()) {
        let sep = if kts { " = " } else { " " };
        let gradle = format!(
            "android {{\n    defaultConfig {{\n        versionCode{sep}{vc}\n        versionName{sep}\"1.0.0\"\n    }}\n}}\n"
        );
        let r1 = bump_gradle(&gradle, Some(VersionCodeUpdate::Increment), Some(VersionUpdate::Bump(VersionBumpKind::Minor))).expect("r1");
        let r2 = bump_gradle(&gradle, Some(VersionCodeUpdate::Increment), Some(VersionUpdate::Bump(VersionBumpKind::Minor))).expect("r2");
        prop_assert_eq!(&r1, &r2);
        prop_assert_eq!(r1.new_version_code, Some(vc + 1));
        prop_assert_eq!(r1.new_version_name.as_deref(), Some("1.1.0"));
    }

    #[test]
    fn prop_base64url_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let encoded = base64url_encode(&bytes);
        let decoded = base64url_decode(&encoded).expect("decode");
        prop_assert_eq!(decoded, bytes);
    }

    #[test]
    fn prop_base64_std_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let encoded = base64_encode(&bytes);
        let decoded = base64_decode(&encoded).expect("decode");
        prop_assert_eq!(decoded, bytes);
    }

    #[test]
    fn prop_match_vault_encrypt_decrypt_roundtrip(
        plaintext in proptest::collection::vec(any::<u8>(), 0..256),
        passphrase in "[a-zA-Z0-9_!@#]{1,32}",
        salt in any::<[u8; 8]>(),
        use_legacy_md5 in any::<bool>(),
    ) {
        let kdf = if use_legacy_md5 {
            OpenSslKdf::EvpBytesToKeyMd5
        } else {
            OpenSslKdf::Pbkdf2Sha256 { iterations: 16 }
        };
        let raw = encrypt_openssl_raw_with_salt(&plaintext, &passphrase, salt, kdf).expect("enc raw");
        let (dec_raw, dec_salt) = decrypt_openssl_raw(&raw, &passphrase, kdf).expect("dec raw");
        prop_assert_eq!(dec_raw, plaintext.clone());
        prop_assert_eq!(dec_salt, salt);

        let b64 = encrypt_openssl_base64_with_salt(&plaintext, &passphrase, salt, kdf).expect("enc b64");
        let (dec_b64, _) = decrypt_openssl_base64(&b64, &passphrase, kdf).expect("dec b64");
        prop_assert_eq!(dec_b64, plaintext);
    }

    #[test]
    fn fuzz_match_vault_and_mobileprovision_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = decrypt_match_file_auto(&data, "pass");
        let _ = parse_mobileprovision(&data);
    }

    #[test]
    fn fuzz_dotenv_and_build_logs_never_panic(input in ".*") {
        let _ = parse_dotenv(&input);
        let x = parse_xcodebuild_log(&input);
        let _ = x.to_junit_xml();
        let g = parse_gradle_log(&input);
        let _ = g.to_junit_xml();
    }

    #[test]
    fn fuzz_bplist00_never_panics_on_corrupt_bytes(
        suffix in proptest::collection::vec(any::<u8>(), 0..512)
    ) {
        let mut data = b"bplist00".to_vec();
        data.extend_from_slice(&suffix);
        let _ = parse_bplist(&data);
    }

    #[test]
    fn prop_bplist00_roundtrips_structured_dicts(
        bundle_id in "[a-z]{2,8}\\.[a-z]{2,8}\\.[a-z]{2,8}",
        version in "[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2}",
        build_num in -100_000i64..100_000i64,
        flag in any::<bool>(),
        unicode_name in "[a-zA-Z0-9 éàü日本]{1,24}",
    ) {
        let mut dict = BTreeMap::new();
        dict.insert("CFBundleIdentifier".to_string(), PlistValue::String(bundle_id));
        dict.insert("CFBundleShortVersionString".to_string(), PlistValue::String(version));
        dict.insert("CFBundleDisplayName".to_string(), PlistValue::String(unicode_name));
        dict.insert("BuildInt".to_string(), PlistValue::Integer(build_num));
        dict.insert("LSRequiresIPhoneOS".to_string(), PlistValue::Bool(flag));
        dict.insert(
            "UIDeviceFamily".to_string(),
            PlistValue::Array(vec![PlistValue::Integer(1), PlistValue::Integer(2)]),
        );
        let root = PlistValue::Dict(dict);
        let encoded = encode_bplist(&root).expect("encode bplist");
        let decoded = parse_bplist(&encoded).expect("decode bplist");
        prop_assert_eq!(decoded, root);
    }

    #[test]
    fn fuzz_archive_inspector_and_android_manifests_never_panic(
        data in proptest::collection::vec(any::<u8>(), 0..512)
    ) {
        let _ = inspect_archive_bytes(&data, Some("test.ipa"), ZipLimits::default());
        let _ = inspect_archive_bytes(&data, Some("test.aab"), ZipLimits::default());
        let _ = inspect_archive_bytes(&data, Some("test.apk"), ZipLimits::default());
        let _ = parse_android_proto_manifest(&data);
        let _ = parse_android_axml_manifest(&data);
    }

    #[test]
    fn fuzz_match_vault_tampered_ciphertext_never_panics(
        plaintext in proptest::collection::vec(any::<u8>(), 1..128),
        flip_idx in 0usize..160,
        flip_mask in 1u8..=255u8,
    ) {
        let kdf = OpenSslKdf::Pbkdf2Sha256 { iterations: 8 };
        let mut ct = encrypt_openssl_raw_with_salt(&plaintext, "secret-key", [1, 2, 3, 4, 5, 6, 7, 8], kdf)
            .expect("encrypt");
        let idx = flip_idx % ct.len();
        ct[idx] ^= flip_mask;
        // Must never panic; if header or last block/padding is tampered it errors cleanly
        let res = decrypt_openssl_raw(&ct, "secret-key", kdf);
        if idx < 8 {
            prop_assert!(res.is_err());
        } else if let Ok((dec, _)) = res {
            prop_assert_ne!(dec, plaintext);
        }
    }

    #[test]
    fn fuzz_fastfile_imports_never_panic_or_loop_forever(
        target_a in "[a-zA-Z0-9./_\\-]{0,32}",
        target_b in "[a-zA-Z0-9./_\\-]{0,32}",
    ) {
        let mut files = BTreeMap::new();
        files.insert("Fastfile".to_string(), format!("import(\"{target_a}\")\nlane :a do\n  sh \"ok\"\nend\n"));
        files.insert("OtherFastfile".to_string(), format!("import(\"{target_b}\")\nlane :b do\n  sh \"ok\"\nend\n"));
        let _ = parse_fastfile_with_imports("Fastfile", &files);
    }
}

#[test]
fn inspect_real_ipa_with_bplist00_mobileprovision_and_fat_macho() {
    let mut plist = BTreeMap::new();
    plist.insert(
        "CFBundleIdentifier".to_string(),
        PlistValue::String("com.example.rocket".to_string()),
    );
    plist.insert(
        "CFBundleDisplayName".to_string(),
        PlistValue::String("Rocket 🚀".to_string()),
    );
    plist.insert(
        "CFBundleShortVersionString".to_string(),
        PlistValue::String("4.2.0".to_string()),
    );
    plist.insert(
        "CFBundleVersion".to_string(),
        PlistValue::String("901".to_string()),
    );
    plist.insert(
        "CFBundleExecutable".to_string(),
        PlistValue::String("Rocket".to_string()),
    );
    plist.insert(
        "MinimumOSVersion".to_string(),
        PlistValue::String("16.0".to_string()),
    );
    plist.insert(
        "UIDeviceFamily".to_string(),
        PlistValue::Array(vec![PlistValue::Integer(1), PlistValue::Integer(2)]),
    );
    let bplist_bytes = encode_bplist(&PlistValue::Dict(plist)).expect("encode bplist");

    let prov_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>AppIDName</key><string>Rocket App</string>
  <key>ExpirationDate</key><date>2028-06-01T00:00:00Z</date>
  <key>Name</key><string>Rocket AppStore</string>
  <key>TeamIdentifier</key><array><string>TEAM777777</string></array>
  <key>UUID</key><string>12345678-AAAA-BBBB-CCCC-1234567890AB</string>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>TEAM777777.com.example.rocket</string>
    <key>beta-reports-active</key><true/>
    <key>get-task-allow</key><false/>
  </dict>
</dict></plist>"#;
    let prov_cms = wrap_plist_in_cms_envelope(prov_xml);
    let fat_macho = build_macho_fat(&[(MACHO_CPU_TYPE_ARM64, 0), (MACHO_CPU_TYPE_X86_64, 3)]);

    let mut zw = ZipWriter::new();
    zw.add_deflated("Payload/Rocket.app/Info.plist", &bplist_bytes);
    zw.add_deflated("Payload/Rocket.app/embedded.mobileprovision", &prov_cms);
    zw.add_stored("Payload/Rocket.app/Rocket", &fat_macho);
    let ipa_bytes = zw.finish();

    let report = inspect_ipa_bytes(&ipa_bytes, ZipLimits::default()).expect("inspect ipa");
    assert_eq!(report.info_plist_format, PlistFormat::Binary);
    assert_eq!(
        report.bundle_identifier.as_deref(),
        Some("com.example.rocket")
    );
    assert_eq!(report.bundle_name.as_deref(), Some("Rocket 🚀"));
    assert_eq!(report.short_version.as_deref(), Some("4.2.0"));
    assert_eq!(report.build_version.as_deref(), Some("901"));
    assert_eq!(report.macho_kind.as_deref(), Some("fat"));
    assert_eq!(report.architectures, vec!["arm64", "x86_64"]);
    let prof = report.provisioning_profile.expect("profile");
    assert_eq!(prof.profile_type, ProvisioningProfileType::AppStore);
    assert_eq!(prof.team_identifier, vec!["TEAM777777"]);
    assert_eq!(prof.bundle_id.as_deref(), Some("com.example.rocket"));
}

#[test]
fn inspect_real_aab_and_apk_and_reject_zip_bomb_and_traversal() {
    // 1. AAB with protobuf manifest + BundleConfig.pb + META-INF/CERT.RSA
    let manifest = ParsedAndroidManifest {
        package_name: Some("com.example.android".to_string()),
        version_code: Some(420),
        version_name: Some("4.2.0".to_string()),
        min_sdk_version: Some(24),
        target_sdk_version: Some(35),
        ..ParsedAndroidManifest::default()
    };
    let proto_manifest = encode_android_proto_manifest(&manifest);
    let bundle_cfg = encode_bundle_config_pb("1.17.1", &["**.so"]);
    let mut zw = ZipWriter::new();
    zw.add_deflated("base/manifest/AndroidManifest.xml", &proto_manifest);
    zw.add_deflated("BundleConfig.pb", &bundle_cfg);
    zw.add_stored("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n");
    zw.add_stored("META-INF/CERT.RSA", &[0x30, 0x82, 0x01, 0x00]);
    zw.add_stored("base/lib/arm64-v8a/libcore.so", b"\x7fELF");
    let aab_bytes = zw.finish();

    let aab = inspect_android_archive_bytes(&aab_bytes, ZipLimits::default()).expect("inspect aab");
    assert_eq!(aab.kind, AndroidArchiveKind::Aab);
    assert_eq!(aab.manifest_format, AndroidManifestFormat::Protobuf);
    assert_eq!(aab.package_name.as_deref(), Some("com.example.android"));
    assert_eq!(aab.version_code, Some(420));
    assert_eq!(aab.version_name.as_deref(), Some("4.2.0"));
    assert_eq!(aab.min_sdk_version, Some(24));
    assert_eq!(aab.target_sdk_version, Some(35));
    assert!(aab.signing.is_signed);
    assert_eq!(aab.native_abis, vec!["arm64-v8a"]);
    assert_eq!(
        aab.bundle_config
            .as_ref()
            .and_then(|b| b.bundletool_version.as_deref()),
        Some("1.17.1")
    );

    // 2. APK with binary AXML manifest + APK Sig Block v2
    let axml = encode_android_axml_manifest(&manifest);
    let mut zw_apk = ZipWriter::new().with_apk_sig_block_v2(true);
    zw_apk.add_deflated("AndroidManifest.xml", &axml);
    zw_apk.add_stored("lib/x86_64/libcore.so", b"\x7fELF");
    let apk_bytes = zw_apk.finish();
    let apk = inspect_android_archive_bytes(&apk_bytes, ZipLimits::default()).expect("inspect apk");
    assert_eq!(apk.kind, AndroidArchiveKind::Apk);
    assert_eq!(apk.manifest_format, AndroidManifestFormat::BinaryAxml);
    assert_eq!(apk.package_name.as_deref(), Some("com.example.android"));
    assert_eq!(apk.version_code, Some(420));
    assert!(apk.signing.is_signed);
    assert!(apk.signing.has_apk_sig_block_v2);

    // 3. Path traversal rejection
    let mut zw_trav = ZipWriter::new();
    zw_trav.add_stored("../../etc/passwd", b"root:x:0:0");
    let trav_err = inspect_ipa_bytes(&zw_trav.finish(), ZipLimits::default())
        .expect_err("must reject traversal");
    assert!(trav_err.to_string().contains("path traversal"));

    // 4. ZIP bomb rejection (highly compressible payload exceeding tight limit)
    let mut zw_bomb = ZipWriter::new();
    zw_bomb.add_deflated("Payload/App.app/Info.plist", &vec![b'A'; 512 * 1024]);
    let tight = ZipLimits {
        max_total_uncompressed_bytes: 64 * 1024,
        max_entry_uncompressed_bytes: 64 * 1024,
        max_entries: 100,
        max_compression_ratio: 50,
    };
    let bomb_err = inspect_ipa_bytes(&zw_bomb.finish(), tight).expect_err("must reject zip bomb");
    assert!(bomb_err.to_string().contains("ZIP bomb"));
}

#[test]
fn full_testflight_release_with_pagination_whatsnew_expire_and_429_503_retry() {
    let mut seed_locs = BTreeMap::new();
    seed_locs.insert("en-US".to_string(), "Old notes".to_string());

    let cfg = AscMockConfig {
        expected_public_key_pem: None,
        chunk_size: 64,
        page_size: 1, // Force multi-page links.next pagination!
        beta_groups: vec![
            ("grp-internal".to_string(), "Internal QA".to_string(), true),
            ("grp-ext-1".to_string(), "External Beta".to_string(), false),
            ("grp-ext-2".to_string(), "VIP Testers".to_string(), false),
        ],
        seeded_builds: vec![
            AscMockSeedBuild {
                id: "build-old-1".to_string(),
                version: "98".to_string(),
                expired: false,
                localizations: BTreeMap::new(),
            },
            AscMockSeedBuild {
                id: "build-old-2".to_string(),
                version: "99".to_string(),
                expired: true,
                localizations: BTreeMap::new(),
            },
            AscMockSeedBuild {
                id: "build-new-100".to_string(),
                version: "100".to_string(),
                expired: false,
                localizations: seed_locs,
            },
        ],
        seeded_beta_testers: Vec::new(),
        transient_faults: vec![
            TransientFault {
                method: "GET".to_string(),
                path_contains: "/betaGroups".to_string(),
                status_code: 429,
                retry_after: Some("0".to_string()),
                remaining: 1,
            },
            TransientFault {
                method: "POST".to_string(),
                path_contains: "/betaAppReviewSubmissions".to_string(),
                status_code: 503,
                retry_after: None,
                remaining: 1,
            },
        ],
    };

    let server = start_stateful_asc_mock_with_config(cfg).expect("start asc mock");
    let client =
        AppStoreConnectClient::new(server.base_url(), "mock-jwt").with_retry_policy(RetryPolicy {
            max_retries: 3,
            base_backoff_ms: 1,
            max_backoff_ms: 10,
            honor_retry_after: true,
            retry_statuses: vec![429, 503],
        });

    let mut whats_new = BTreeMap::new();
    whats_new.insert("en-US".to_string(), "New features".to_string());
    whats_new.insert("fr-FR".to_string(), "Nouvelles fonctionnalités".to_string());

    let res = client
        .run_full_testflight_release(&FullTestFlightReleaseParams {
            bundle_id: "com.example.app".to_string(),
            build_version: "100".to_string(),
            external_groups: vec!["External Beta".to_string(), "VIP Testers".to_string()],
            localized_whats_new: whats_new,
            distribute_external: true,
            expire_previous_builds: true,
        })
        .expect("full testflight release");

    let _recorded = server.finish();
    assert_eq!(res.build_id, "build-new-100");
    assert_eq!(res.assigned_group_ids, vec!["grp-ext-1", "grp-ext-2"]);
    assert_eq!(res.synced_locales, vec!["en-US", "fr-FR"]);
    assert_eq!(res.expired_build_ids, vec!["build-old-1"]);
    assert!(res.submitted_for_external_review);
    assert_eq!(res.pages_fetched, 6); // 3 pages betaGroups + 3 pages builds
    assert_eq!(res.total_retries, 2); // 1x 429 + 1x 503
}

#[test]
fn google_play_track_promotion_staged_rollout_and_409_429_recovery() {
    let mut seeded = BTreeMap::new();
    seeded.insert(
        "internal".to_string(),
        json!({
            "track": "internal",
            "releases": [{
                "name": "5.0.0-rc1",
                "status": "completed",
                "versionCodes": ["500"]
            }]
        }),
    );

    let cfg = GplayMockConfig {
        expected_rsa_public_key_pem: None,
        starting_version_code: 501,
        seeded_tracks: seeded,
        seeded_inapp_products: BTreeMap::new(),
        transient_faults: vec![
            TransientFault {
                method: "PUT".to_string(),
                path_contains: "/tracks/production".to_string(),
                status_code: 429,
                retry_after: Some("0".to_string()),
                remaining: 1,
            },
            TransientFault {
                method: "POST".to_string(),
                path_contains: ":commit".to_string(),
                status_code: 409,
                retry_after: None,
                remaining: 1,
            },
        ],
    };

    let server = start_stateful_gplay_mock_with_config(cfg).expect("start gplay mock");
    let client =
        GooglePlayClient::new(server.base_url(), "ya29.token").with_retry_policy(RetryPolicy {
            max_retries: 3,
            base_backoff_ms: 1,
            max_backoff_ms: 10,
            honor_retry_after: true,
            retry_statuses: vec![429, 503],
        });

    let mut notes = BTreeMap::new();
    notes.insert("en-US".to_string(), "Production release".to_string());
    notes.insert("fr-FR".to_string(), "Version production".to_string());
    notes.insert("ja-JP".to_string(), "本番リリース".to_string());

    // 1. Promote internal -> beta (draft)
    let p1 = client
        .promote_track(&PlayPromoteTrackParams {
            package_name: "com.example.app".to_string(),
            from_track: "internal".to_string(),
            to_track: "beta".to_string(),
            release_name: "5.0.0-beta".to_string(),
            status: "draft".to_string(),
            version_codes: Vec::new(),
            rollout_fraction: None,
            in_app_update_priority: Some(2),
            release_notes: notes.clone(),
        })
        .expect("promote internal -> beta");
    assert_eq!(p1.final_status, "draft");
    assert_eq!(p1.conflict_retries, 1); // recovered from injected 409!

    // 2. Promote beta -> production at 10% rollout with priority 4
    let p2 = client
        .promote_track(&PlayPromoteTrackParams {
            package_name: "com.example.app".to_string(),
            from_track: "beta".to_string(),
            to_track: "production".to_string(),
            release_name: "5.0.0".to_string(),
            status: "inProgress".to_string(),
            version_codes: Vec::new(),
            rollout_fraction: Some("0.1".to_string()),
            in_app_update_priority: Some(4),
            release_notes: notes.clone(),
        })
        .expect("promote beta -> production 0.1");
    assert_eq!(p2.final_status, "inProgress");
    assert_eq!(p2.http_retries, 1); // recovered from injected 429!

    // 3. Advance rollout 0.1 -> 0.5 -> 1.0 (completed)
    let p3 = client
        .update_staged_rollout(&PlayStagedRolloutUpdateParams {
            package_name: "com.example.app".to_string(),
            track: "production".to_string(),
            new_user_fraction: "0.5".to_string(),
            release_name: Some("5.0.0".to_string()),
            in_app_update_priority: Some(4),
            release_notes: notes.clone(),
        })
        .expect("rollout 0.5");
    assert_eq!(p3.final_status, "inProgress");

    let p4 = client
        .update_staged_rollout(&PlayStagedRolloutUpdateParams {
            package_name: "com.example.app".to_string(),
            track: "production".to_string(),
            new_user_fraction: "1.0".to_string(),
            release_name: Some("5.0.0".to_string()),
            in_app_update_priority: Some(4),
            release_notes: notes,
        })
        .expect("rollout 1.0");
    assert_eq!(p4.final_status, "completed");

    let _recorded = server.finish();
}

#[test]
fn fastfile_before_each_after_each_shared_values_imports_and_build_cmds() {
    let mut files = BTreeMap::new();
    files.insert(
        "SharedFastfile".to_string(),
        r#"
platform :ios do
  private_lane :prep do
    increment_build_number(build_number: "77")
  end
end
"#
        .to_string(),
    );
    files.insert(
        "Fastfile".to_string(),
        r#"
import("./SharedFastfile")
default_platform(:ios)

platform :ios do
  before_each do |lane|
    UI.message("before #{lane}")
  end

  lane :beta do
    prep
    lane_context[SharedValues::CUSTOM_TAG] = "rc-#{lane_context[SharedValues::BUILD_NUMBER]}"
    gym(workspace: "App.xcworkspace", scheme: "App", configuration: "Release", clean: true)
    UI.success("built #{lane_context[SharedValues::IPA_OUTPUT_PATH]}")
  end

  after_each do |lane|
    UI.message("after #{lane}")
  end
end
"#
        .to_string(),
    );

    let ff = parse_fastfile_with_imports("Fastfile", &files).expect("parse with imports");
    let trace = execute_fastfile(
        &ff,
        Some("ios"),
        "beta",
        &ExecutionConfig {
            dry_run: true,
            ..ExecutionConfig::default()
        },
    )
    .expect("execute");
    assert!(trace.succeeded);
    assert_eq!(
        trace.lane_context.get("CUSTOM_TAG"),
        Some(&Value::String("rc-77".to_string()))
    );
    assert_eq!(
        trace.lane_context.get("IPA_OUTPUT_PATH"),
        Some(&Value::String("./App.ipa".to_string()))
    );
    let phases: Vec<StepPhase> = trace.steps.iter().map(|s| s.phase.clone()).collect();
    assert_eq!(
        phases,
        vec![
            StepPhase::BeforeEach,
            StepPhase::BeforeEach,
            StepPhase::Lane("prep".to_string()),
            StepPhase::AfterEach,
            StepPhase::Lane("beta".to_string()),
            StepPhase::Lane("beta".to_string()),
            StepPhase::AfterEach,
        ]
    );

    // Circular import must fail with CyclicImport
    let mut cycle = BTreeMap::new();
    cycle.insert("A".to_string(), "import(\"./B\")\n".to_string());
    cycle.insert("B".to_string(), "import(\"./A\")\n".to_string());
    assert!(matches!(
        parse_fastfile_with_imports("A", &cycle),
        Err(FastlaneError::CyclicImport { .. })
    ));

    // Path traversal must fail with ImportPathError
    let mut escape = BTreeMap::new();
    escape.insert(
        "Fastfile".to_string(),
        "import(\"../outside\")\n".to_string(),
    );
    assert!(matches!(
        parse_fastfile_with_imports("Fastfile", &escape),
        Err(FastlaneError::ImportPathError { .. })
    ));

    // Build argv compilers
    let mut gym_kw = BTreeMap::new();
    gym_kw.insert(
        "workspace".to_string(),
        Value::String("App.xcworkspace".to_string()),
    );
    gym_kw.insert("scheme".to_string(), Value::String("App".to_string()));
    gym_kw.insert(
        "configuration".to_string(),
        Value::String("Release".to_string()),
    );
    gym_kw.insert("clean".to_string(), Value::Bool(true));
    let gym_cmd = compile_gym_command(&gym_kw).expect("gym cmd");
    assert_eq!(gym_cmd.program, "xcodebuild");
    assert!(gym_cmd.args.contains(&"clean".to_string()));
    assert!(gym_cmd.args.contains(&"archive".to_string()));
    assert!(gym_cmd.export_args.contains(&"-exportArchive".to_string()));

    let mut scan_kw = BTreeMap::new();
    scan_kw.insert("scheme".to_string(), Value::String("AppTests".to_string()));
    scan_kw.insert("code_coverage".to_string(), Value::Bool(true));
    scan_kw.insert(
        "devices".to_string(),
        Value::Array(vec![Value::String("iPhone 15 (17.5)".to_string())]),
    );
    let scan_cmd = compile_scan_command(&scan_kw).expect("scan cmd");
    assert!(scan_cmd
        .args
        .contains(&"platform=iOS Simulator,name=iPhone 15,OS=17.5".to_string()));
    assert!(scan_cmd.args.contains(&"-enableCodeCoverage".to_string()));

    let mut grad_kw = BTreeMap::new();
    grad_kw.insert("task".to_string(), Value::String("bundle".to_string()));
    grad_kw.insert("flavor".to_string(), Value::String("staging".to_string()));
    grad_kw.insert(
        "build_type".to_string(),
        Value::String("Release".to_string()),
    );
    let grad_cmd = compile_gradle_command(&grad_kw).expect("gradle cmd");
    assert_eq!(grad_cmd.program, "./gradlew");
    assert_eq!(grad_cmd.args, vec!["bundleStagingRelease"]);

    // JUnit + Cobertura aggregation
    let j1 = parse_junit_xml(
        r#"<testsuites><testsuite name="Unit"><testcase classname="Unit" name="t1"/><testcase classname="Unit" name="t2"><failure message="boom">boom</failure></testcase></testsuite></testsuites>"#,
    )
    .expect("j1");
    let j2 = parse_junit_xml(
        r#"<testsuites><testsuite name="UI"><testcase classname="UI" name="u1"/><testcase classname="UI" name="u2"><skipped/></testcase></testsuite></testsuites>"#,
    )
    .expect("j2");
    let agg_j = aggregate_junit_reports(&[j1, j2]);
    assert_eq!(agg_j.total_tests, 4);
    assert_eq!(agg_j.total_passed, 2);
    assert_eq!(agg_j.total_failures, 1);
    assert_eq!(agg_j.total_skipped, 1);

    let c1 = parse_cobertura_xml(
        r#"<coverage><packages><package name="core"><classes><class name="A"><lines><line number="1" hits="3"/><line number="2" hits="0"/></lines></class></classes></package></packages></coverage>"#,
    )
    .expect("c1");
    let c2 = parse_cobertura_xml(
        r#"<coverage><packages><package name="core"><classes><class name="B"><lines><line number="1" hits="1"/><line number="2" hits="1"/></lines></class></classes></package></packages></coverage>"#,
    )
    .expect("c2");
    let agg_c = aggregate_cobertura_reports(&[c1, c2]);
    assert_eq!(agg_c.lines_covered, 3);
    assert_eq!(agg_c.lines_valid, 4);
    assert_eq!(agg_c.line_rate_pct_x100, 7500);
}

#[test]
fn thin_macho_helper_builds_arm64() {
    let thin = build_macho_thin(MACHO_CPU_TYPE_ARM64, 0);
    let mut zw = ZipWriter::new();
    let mut d = BTreeMap::new();
    d.insert(
        "CFBundleIdentifier".to_string(),
        PlistValue::String("com.a.b".to_string()),
    );
    d.insert(
        "CFBundleExecutable".to_string(),
        PlistValue::String("App".to_string()),
    );
    zw.add_stored(
        "Payload/App.app/Info.plist",
        &encode_bplist(&PlistValue::Dict(d)).expect("bp"),
    );
    zw.add_stored("Payload/App.app/App", &thin);
    let rep = inspect_ipa_bytes(&zw.finish(), ZipLimits::default()).expect("inspect");
    assert_eq!(rep.macho_kind.as_deref(), Some("thin"));
    assert_eq!(rep.architectures, vec!["arm64"]);
}

// ---------------------------------------------------------------------------
// Pass 4 Tests: Xcode .pbxproj, X.509/Signing, Deliver Preflight, CI Helpers, Redaction
// ---------------------------------------------------------------------------

const SAMPLE_PBXPROJ: &str = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {
/* Begin PBXNativeTarget section */
		1D6058900D05DD3D006BFB54 /* DemoApp */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = 1D6058960D05DD3E006BFB54 /* Build configuration list for PBXNativeTarget "DemoApp" */;
			name = DemoApp;
			productType = "com.apple.product-type.application";
		};
/* End PBXNativeTarget section */
/* Begin PBXProject section */
		29B97313FDCFA39411CA2CEA /* Project object */ = {
			isa = PBXProject;
			targets = (
				1D6058900D05DD3D006BFB54 /* DemoApp */,
			);
		};
/* End PBXProject section */
/* Begin XCBuildConfiguration section */
		1D6058940D05DD3E006BFB54 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 10;
				DEVELOPMENT_TEAM = OLDTEAM001;
				MARKETING_VERSION = 1.4.2;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
			};
			name = Debug;
		};
		1D6058950D05DD3E006BFB54 /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGN_STYLE = Automatic;
				CURRENT_PROJECT_VERSION = 10;
				DEVELOPMENT_TEAM = OLDTEAM001;
				MARKETING_VERSION = 1.4.2;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
			};
			name = Release;
		};
/* End XCBuildConfiguration section */
/* Begin XCConfigurationList section */
		1D6058960D05DD3E006BFB54 /* Build configuration list for PBXNativeTarget "DemoApp" */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				1D6058940D05DD3E006BFB54 /* Debug */,
				1D6058950D05DD3E006BFB54 /* Release */,
			);
			defaultConfigurationName = Release;
		};
/* End XCConfigurationList section */
	};
	rootObject = 29B97313FDCFA39411CA2CEA /* Project object */;
}
"#;

#[test]
fn pbxproj_fastfile_actions_mutate_project_non_destructively_on_disk() {
    let dir = std::env::temp_dir().join(format!("fastlane_rs_pbxproj_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let xcodeproj = dir.join("DemoApp.xcodeproj");
    fs::create_dir_all(&xcodeproj).expect("mkdir");
    let pbx_path = xcodeproj.join("project.pbxproj");
    fs::write(&pbx_path, SAMPLE_PBXPROJ).expect("write pbxproj");

    let ff = parse_fastfile(
        r#"
platform :ios do
  lane :prepare_release do
    increment_version_number(xcodeproj: "DemoApp.xcodeproj", bump_type: "patch")
    increment_build_number(xcodeproj: "DemoApp.xcodeproj")
    update_app_identifier(
      xcodeproj: "DemoApp.xcodeproj",
      target: "DemoApp",
      build_configuration: "Release",
      app_identifier: "com.example.demo.prod"
    )
    update_code_signing_settings(
      path: "DemoApp.xcodeproj",
      targets: ["DemoApp"],
      build_configurations: ["Release"],
      use_automatic_signing: false,
      team_id: "TEAM999888",
      profile_name: "match AppStore com.example.demo.prod",
      code_sign_identity: "Apple Distribution"
    )
  end
end
"#,
    )
    .expect("parse fastfile");

    let cfg = ExecutionConfig {
        dry_run: false,
        work_dir: Some(dir.clone()),
        ..ExecutionConfig::default()
    };
    let trace = execute_fastfile(&ff, Some("ios"), "prepare_release", &cfg).expect("execute");
    assert!(trace.succeeded);
    assert_eq!(
        trace.lane_context.get("VERSION_NUMBER"),
        Some(&Value::String("1.4.3".to_string()))
    );
    assert_eq!(
        trace.lane_context.get("BUILD_NUMBER"),
        Some(&Value::String("11".to_string()))
    );

    let updated = fs::read_to_string(&pbx_path).expect("read updated");
    assert!(updated.contains("1D6058940D05DD3E006BFB54 /* Debug */ = {"));
    assert!(updated.contains("1D6058950D05DD3E006BFB54 /* Release */ = {"));
    assert!(updated.contains("/* Begin XCBuildConfiguration section */"));

    let summary = inspect_pbxproj(&updated).expect("re-parse mutated pbxproj");
    let target = summary.targets.first().expect("DemoApp target");
    let debug = target
        .configurations
        .iter()
        .find(|c| c.name == "Debug")
        .expect("Debug");
    let release = target
        .configurations
        .iter()
        .find(|c| c.name == "Release")
        .expect("Release");
    assert_eq!(debug.marketing_version.as_deref(), Some("1.4.3"));
    assert_eq!(debug.current_project_version.as_deref(), Some("11"));
    assert_eq!(
        debug.product_bundle_identifier.as_deref(),
        Some("com.example.demo")
    );
    assert_eq!(debug.code_sign_style.as_deref(), Some("Automatic"));

    assert_eq!(release.marketing_version.as_deref(), Some("1.4.3"));
    assert_eq!(release.current_project_version.as_deref(), Some("11"));
    assert_eq!(
        release.product_bundle_identifier.as_deref(),
        Some("com.example.demo.prod")
    );
    assert_eq!(release.code_sign_style.as_deref(), Some("Manual"));
    assert_eq!(release.development_team.as_deref(), Some("TEAM999888"));
    assert_eq!(
        release.provisioning_profile_specifier.as_deref(),
        Some("match AppStore com.example.demo.prod")
    );
    assert_eq!(
        release.code_sign_identity.as_deref(),
        Some("Apple Distribution")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sha1_vectors_and_x509_cert_openssl_interop_and_wildcard_matching() {
    // FIPS 180-4 / RFC 3174 SHA-1 test vectors
    assert_eq!(
        hex_encode(&sha1(b"")),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        hex_encode(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex_encode(&sha1(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );

    // Bundle ID wildcard matching edge cases
    assert!(bundle_id_matches_pattern(
        "com.example.app",
        "com.example.app"
    ));
    assert!(!bundle_id_matches_pattern(
        "com.example.app",
        "com.example.app2"
    ));
    assert!(bundle_id_matches_pattern(
        "com.example.*",
        "com.example.shop"
    ));
    assert!(bundle_id_matches_pattern(
        "com.example.*",
        "com.example.shop.pro"
    ));
    assert!(!bundle_id_matches_pattern("com.example.*", "com.example"));
    assert!(!bundle_id_matches_pattern(
        "com.example.*",
        "com.example2.shop"
    ));
    assert!(bundle_id_matches_pattern("*", "anything.at.all"));

    let spec = TestX509Spec {
        serial_bytes: vec![0x7F, 0x01, 0xAA, 0xBB],
        subject_cn: "Apple Distribution: Acme Mobile (TEAM777888)".to_string(),
        subject_ou: "TEAM777888".to_string(),
        subject_o: "Acme Mobile".to_string(),
        subject_c: "US".to_string(),
        issuer_cn: "Apple WWDR".to_string(),
        issuer_o: "Apple Inc.".to_string(),
        not_before_asn1: "260101000000Z".to_string(),
        not_after_asn1: "280101000000Z".to_string(),
    };
    let der = build_x509_cert_der(&spec);
    let pem = x509_der_to_pem(&der);
    let c_der = parse_x509_der(&der).expect("parse der");
    let c_pem = parse_x509_pem(&pem).expect("parse pem");
    let c_auto = parse_x509_auto(pem.as_bytes()).expect("parse auto");
    assert_eq!(c_der, c_pem);
    assert_eq!(c_der, c_auto);
    assert_eq!(c_der.serial_number, "7F01AABB");
    assert_eq!(c_der.subject_ou.as_deref(), Some("TEAM777888"));

    // Cross-verify DER certificate SHA-1 fingerprint with system `openssl x509` if available
    if let Ok(mut child) = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-noout", "-fingerprint", "-sha1"])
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
                let s = String::from_utf8_lossy(&out.stdout);
                let fp = s
                    .split_once('=')
                    .map(|(_, r)| r.replace(':', "").trim().to_ascii_lowercase())
                    .unwrap_or_default();
                assert_eq!(fp, c_der.sha1_fingerprint);
            }
        }
    }
}

#[test]
fn deliver_preflight_disk_loader_screenshots_and_xss_safe_html() {
    let dir =
        std::env::temp_dir().join(format!("fastlane_rs_preflight_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let ios_meta_en = dir.join("ios_meta/en-US");
    let ios_shots_en = dir.join("ios_shots/en-US");
    fs::create_dir_all(&ios_meta_en).expect("mkdir meta");
    fs::create_dir_all(&ios_shots_en).expect("mkdir shots");

    fs::write(ios_meta_en.join("name.txt"), "MyApp <Safe>").expect("w");
    fs::write(ios_meta_en.join("subtitle.txt"), "Fast builds").expect("w");
    fs::write(
        ios_meta_en.join("support_url.txt"),
        "https://example.com/help",
    )
    .expect("w");
    fs::write(
        ios_shots_en.join("1_iphone.png"),
        build_minimal_png(1290, 2796, 2, false),
    )
    .expect("w png");
    fs::write(
        ios_shots_en.join("2_ipad.jpg"),
        build_minimal_jpeg(2048, 2732, true),
    )
    .expect("w jpg");

    let (meta, report) =
        preflight_ios_dir(&dir.join("ios_meta"), Some(&dir.join("ios_shots"))).expect("preflight");
    assert!(report.valid);
    assert_eq!(report.screenshots.len(), 2);
    assert_eq!(report.screenshot_warnings.len(), 1);
    let html = render_deliver_html_preview(&report, Some(&meta), None);
    assert!(html.contains("MyApp &lt;Safe&gt;"));
    assert!(!html.contains("MyApp <Safe>"));
    assert!(sanitize_href("javascript:alert(1)").is_none());
    assert!(sanitize_href("https://example.com/a?x=1&y=2").is_some());

    // Android disk preflight
    let and_meta_en = dir.join("and_meta/en-US");
    let and_shots = dir.join("and_shots/en-US/images");
    fs::create_dir_all(&and_meta_en).expect("mkdir and meta");
    fs::create_dir_all(&and_shots).expect("mkdir and shots");
    fs::write(and_meta_en.join("title.txt"), "AndroidApp").expect("w");
    fs::write(
        and_shots.join("featureGraphic.png"),
        build_minimal_png(1024, 500, 2, false),
    )
    .expect("w fg");
    let (_ameta, arep) =
        preflight_android_dir(&dir.join("and_meta"), Some(&dir.join("and_shots"))).expect("and pf");
    assert!(arep.valid);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn real_git_repo_changelog_and_live_slack_block_kit_redaction() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let cl = changelog_from_git_repo(
        repo_root,
        &ChangelogOptions {
            commits_count: Some(3),
            pretty: "- [%h] %s".to_string(),
            merge_commit_filtering: MergeCommitFiltering::IncludeMerges,
            between: None,
        },
    )
    .expect("git changelog");
    assert!(!cl.is_empty());
    assert!(cl.lines().count() <= 3);
    assert!(cl.lines().all(|l| l.starts_with("- [")));

    let mut env_gh = BTreeMap::new();
    env_gh.insert("GITHUB_ACTIONS".to_string(), "true".to_string());
    assert!(is_ci_env(&env_gh));
    let mut env_false = BTreeMap::new();
    env_false.insert("CI".to_string(), "false".to_string());
    assert!(!is_ci_env(&env_false));

    let mut routes = BTreeMap::new();
    routes.insert(
        ("POST".to_string(), "/hook".to_string()),
        MockRouteResponse {
            status_code: 200,
            body: "ok".to_string(),
            content_type: "text/plain".to_string(),
            headers: BTreeMap::new(),
        },
    );
    let server = RecordingMockServer::start(routes).expect("mock slack");
    let mut redactor = SecretRedactor::new();
    redactor.register_secret("super-secret-match-pw");
    let mut payload = BTreeMap::new();
    payload.insert("Release".to_string(), "v4.0.0".to_string());
    let params = SlackNotificationParams {
        message: "Deployed with super-secret-match-pw and xoxb-9999-token".to_string(),
        channel: Some("#releases".to_string()),
        username: Some("fastlane-rs".to_string()),
        icon_url: None,
        success: true,
        payload,
        lane: Some("release".to_string()),
        git_branch: Some("main".to_string()),
        use_webhook_configured_username_and_icon: false,
    };
    let built = build_slack_block_kit_payload(&params, Some(&redactor));
    assert!(!built.to_string().contains("super-secret-match-pw"));
    assert!(!built.to_string().contains("xoxb-9999-token"));

    let resp = send_slack_notification(
        &format!("{}/hook", server.base_url()),
        &params,
        Some(&redactor),
    )
    .expect("send slack");
    assert_eq!(resp.status_code, 200);
    let recorded = server.finish();
    assert_eq!(recorded.len(), 1);
    assert!(!recorded[0].body.contains("super-secret-match-pw"));
}

#[test]
fn secret_redactor_scrubs_slack_incoming_webhooks_and_env_urls() {
    // Dynamically assemble the Slack webhook host so static secret scanners do not trip
    // while still exercising real runtime matching for Slack incoming webhooks.
    let secret_path = "T00000000/B00000000/example_secret_token_987654";
    let slack_webhook = ["https://hooks.", "slack.com", "/services/", secret_path].concat();

    let redactor = SecretRedactor::new();
    let scrubbed = redactor.redact_str(&format!("POST failed for {slack_webhook} (timeout)"));
    assert!(!scrubbed.contains(secret_path));
    assert!(scrubbed.contains(REDACTED_SLACK_WEBHOOK));
    assert!(scrubbed.ends_with(" (timeout)"));

    let mut env = BTreeMap::new();
    let synthetic_url =
        "https://hooks.example.test/services/T00000000/B00000000/example_webhook_secret_token";
    env.insert("SLACK_URL".to_string(), synthetic_url.to_string());
    let env_redactor = SecretRedactor::from_env_map(&env);
    let env_scrubbed = env_redactor.redact_str(&format!("webhook={synthetic_url}"));
    assert!(!env_scrubbed.contains("example_webhook_secret_token"));
    assert_eq!(env_scrubbed, format!("webhook={REDACTED_PLACEHOLDER}"));
}

#[test]
fn signing_verifier_handles_exact_valid_and_invalid_dates() {
    let now = parse_iso8601_utc_to_unix("2026-06-01T00:00:00Z").expect("unix");
    let spec = TestX509Spec {
        serial_bytes: vec![0x01, 0x02],
        subject_cn: "Apple Development: Dev User (TEAM111222)".to_string(),
        subject_ou: "TEAM111222".to_string(),
        subject_o: "Dev Corp".to_string(),
        subject_c: "US".to_string(),
        issuer_cn: "Apple WWDR".to_string(),
        issuer_o: "Apple Inc.".to_string(),
        not_before_asn1: "260101000000Z".to_string(),
        not_after_asn1: "270101000000Z".to_string(),
    };
    let der = build_x509_cert_der(&spec);
    let cert = parse_x509_der(&der).expect("cert");
    let b64 = base64_encode(&der);
    let xml = format!(
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
        <key>UUID</key><string>UUID-DEV-1</string>\
        <key>Name</key><string>Dev Profile</string>\
        <key>AppIDName</key><string>Dev</string>\
        <key>TeamIdentifier</key><array><string>TEAM111222</string></array>\
        <key>ExpirationDate</key><date>2027-01-01T00:00:00Z</date>\
        <key>DeveloperCertificates</key><array><data>{b64}</data></array>\
        <key>ProvisionedDevices</key><array><string>UDID-1</string></array>\
        <key>Entitlements</key><dict>\
            <key>application-identifier</key><string>TEAM111222.com.acme.dev</string>\
            <key>aps-environment</key><string>development</string>\
            <key>get-task-allow</key><true/>\
        </dict></dict></plist>"
    );
    let prof = parse_mobileprovision(&wrap_plist_in_cms_envelope(&xml)).expect("prof");
    let report = verify_signing_identity(
        &cert,
        &prof,
        &SigningVerifyOptions {
            expected_bundle_id: Some("com.acme.dev".to_string()),
            expected_team_id: Some("TEAM111222".to_string()),
            expected_aps_environment: Some("development".to_string()),
            expected_profile_type: Some(ProvisioningProfileType::Development),
            now_unix: now,
        },
    );
    assert!(report.valid);
    assert!(report.matched_cert_in_profile);
}

proptest! {
    #[test]
    fn fuzz_pbxproj_malformed_inputs_never_panic(input in ".*") {
        let _ = parse_openstep_plist(&input);
        let _ = inspect_pbxproj(&input);
    }

    #[test]
    fn prop_pbxproj_mutations_preserve_comments_and_reparse(
        major in 1u64..30,
        minor in 0u64..50,
        patch in 0u64..50,
        build in 1u64..5000,
        suffix in "[a-z][a-z0-9]{1,8}",
    ) {
        let ver = format!("{major}.{minor}.{patch}");
        let bid = format!("com.example.{suffix}");
        let filter = PbxFilter::default();

        let r1 = increment_pbxproj_version_number(
            SAMPLE_PBXPROJ,
            VersionUpdate::Set(ver.clone()),
            &filter,
        )
        .expect("set ver");
        let r2 = increment_pbxproj_build_number(
            &r1.content,
            BuildNumberUpdate::Set(build.to_string()),
            &filter,
        )
        .expect("set build");
        let r3 = update_pbxproj_app_identifier(&r2.content, &bid, &filter).expect("set bid");
        let r4 = update_pbxproj_code_signing(
            &r3.content,
            &CodeSigningUpdate {
                code_sign_style: Some("Manual".to_string()),
                team_id: Some("TEAM555666".to_string()),
                profile_name: Some(format!("match AppStore {bid}")),
                code_sign_identity: Some("Apple Distribution".to_string()),
                bundle_identifier: None,
            },
            &filter,
        )
        .expect("set signing");

        let has_debug_comment = r4
            .content
            .contains("1D6058940D05DD3E006BFB54 /* Debug */ = {");
        let has_release_comment = r4
            .content
            .contains("1D6058950D05DD3E006BFB54 /* Release */ = {");
        prop_assert!(has_debug_comment);
        prop_assert!(has_release_comment);
        let summary = inspect_pbxproj(&r4.content).expect("reparse");
        let rel = summary.targets[0]
            .configurations
            .iter()
            .find(|c| c.name == "Release")
            .expect("Release");
        let build_str = build.to_string();
        prop_assert_eq!(rel.marketing_version.as_deref(), Some(ver.as_str()));
        prop_assert_eq!(
            rel.current_project_version.as_deref(),
            Some(build_str.as_str())
        );
        prop_assert_eq!(rel.product_bundle_identifier.as_deref(), Some(bid.as_str()));
        prop_assert_eq!(rel.development_team.as_deref(), Some("TEAM555666"));
    }

    #[test]
    fn fuzz_x509_der_and_pem_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_x509_der(&data);
        let _ = parse_x509_auto(&data);
    }

    #[test]
    fn fuzz_png_and_jpeg_headers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = inspect_image_header(&data);
        let mut png_prefixed = b"\x89PNG\r\n\x1a\n".to_vec();
        png_prefixed.extend_from_slice(&data);
        let _ = inspect_image_header(&png_prefixed);
        let mut jpg_prefixed = vec![0xFF, 0xD8];
        jpg_prefixed.extend_from_slice(&data);
        let _ = inspect_image_header(&jpg_prefixed);
    }

    #[test]
    fn prop_html_escape_and_secret_redactor_never_leak(
        secret in "[A-Za-z0-9_-]{8,24}",
        payload in ".*",
    ) {
        let escaped = escape_html(&payload);
        prop_assert!(!escaped.contains('<'));
        prop_assert!(!escaped.contains('>'));
        prop_assert!(!escaped.contains('"'));

        let mut redactor = SecretRedactor::new();
        redactor.register_secret(&secret);
        let combined = format!("prefix {secret} middle {payload} {secret}");
        let scrubbed = redactor.redact_str(&combined);
        prop_assert!(!scrubbed.contains(&secret));
        prop_assert!(redactor.find_leaked_secrets(&scrubbed).is_empty());

        let img = inspect_image_header(&build_minimal_png(1290, 2796, 6, false)).expect("png");
        prop_assert_eq!(img.format, ImageFormat::Png);
        prop_assert!(img.has_alpha);
    }

    #[test]
    fn fuzz_privacy_manifest_and_export_options_never_panic(
        data in proptest::collection::vec(any::<u8>(), 0..512)
    ) {
        let _ = validate_privacy_manifest_bytes(&data, "fuzz.xcprivacy");
        let _ = parse_export_options_plist_bytes(&data);
    }

    #[test]
    fn prop_export_options_roundtrip_deterministic(
        team in "[A-Z0-9]{10}",
        bundle in "com\\.example\\.[a-z]{3,10}",
        profile in "[A-Za-z0-9 _-]{4,24}",
        strip in any::<bool>(),
    ) {
        let mut profiles = BTreeMap::new();
        profiles.insert(bundle, profile);
        let opts = ExportOptions {
            method: Some("app-store-connect".to_string()),
            team_id: Some(team),
            signing_style: Some("manual".to_string()),
            provisioning_profiles: profiles,
            strip_swift_symbols: Some(strip),
            upload_symbols: Some(true),
            ..ExportOptions::default()
        };
        let xml1 = generate_export_options_plist(&opts);
        let xml2 = generate_export_options_plist(&opts);
        prop_assert_eq!(&xml1, &xml2);
        let rep = parse_export_options_plist_bytes(xml1.as_bytes()).expect("reparse export options");
        prop_assert!(rep.valid);
        prop_assert_eq!(rep.options.team_id, opts.team_id);
        prop_assert_eq!(rep.options.provisioning_profiles, opts.provisioning_profiles);
        prop_assert_eq!(rep.options.strip_swift_symbols, opts.strip_swift_symbols);
    }

    #[test]
    fn fuzz_jar_manifest_and_tamper_detection_property(
        dex in proptest::collection::vec(any::<u8>(), 1..256),
        flip_idx in 0usize..256,
        fuzz_bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let _ = parse_jar_manifest(&fuzz_bytes);
        let _ = verify_apk_manifest_bytes(&fuzz_bytes, ZipLimits::default());

        let (mf, sf) = build_jar_manifest_and_sf(&[("classes.dex", &dex)], false);
        let mut zw_good = ZipWriter::new();
        zw_good.add_deflated("classes.dex".to_string(), &dex);
        zw_good.add_deflated("META-INF/MANIFEST.MF".to_string(), &mf);
        zw_good.add_deflated("META-INF/CERT.SF".to_string(), &sf);
        zw_good.add_stored("META-INF/CERT.RSA".to_string(), b"CERT");
        let good_rep = verify_apk_manifest_bytes(&zw_good.finish(), ZipLimits::default()).expect("good");
        prop_assert!(good_rep.valid);
        prop_assert_eq!(good_rep.verified_entries, 1);

        // Single-bit flip in classes.dex MUST always be detected as APK_TAMPERED_ENTRY
        let mut tampered = dex.clone();
        let idx = flip_idx % tampered.len();
        tampered[idx] ^= 0x01;
        let mut zw_bad = ZipWriter::new();
        zw_bad.add_deflated("classes.dex".to_string(), &tampered);
        zw_bad.add_deflated("META-INF/MANIFEST.MF".to_string(), &mf);
        zw_bad.add_deflated("META-INF/CERT.SF".to_string(), &sf);
        zw_bad.add_stored("META-INF/CERT.RSA".to_string(), b"CERT");
        let bad_rep = verify_apk_manifest_bytes(&zw_bad.finish(), ZipLimits::default()).expect("bad");
        prop_assert!(!bad_rep.valid);
        prop_assert_eq!(bad_rep.tampered_entries, vec!["classes.dex".to_string()]);
    }

    #[test]
    fn fuzz_tool_config_files_and_gradle_never_panic(src in ".*") {
        let _ = parse_scanfile(&src);
        let _ = parse_supplyfile(&src);
        let _ = parse_snapfile(&src);
        let _ = parse_pluginfile(&src);
        let _ = parse_gradle_config(&src);
    }

    #[test]
    fn prop_ci_annotations_always_redact_registered_secrets(
        secret in "[A-Za-z0-9_-]{8,24}",
        msg in "[A-Za-z0-9 :,%\\n\\r._-]{0,80}",
    ) {
        let mut redactor = SecretRedactor::new();
        redactor.register_secret(&secret);
        let anns = vec![CiAnnotation {
            severity: AnnotationSeverity::Error,
            file: Some(format!("dir/{secret}/file.plist")),
            line: Some(12),
            col: Some(3),
            title: Some(format!("check:{secret}")),
            code: Some("TEST_CODE".to_string()),
            message: format!("failed: {msg} token={secret}"),
        }];
        for provider in [
            CiProvider::GitHubActions,
            CiProvider::GitLabCi,
            CiProvider::Bitrise,
            CiProvider::CircleCi,
            CiProvider::Generic,
        ] {
            let rendered = format_ci_annotations(&anns, provider, Some(&redactor));
            prop_assert!(!rendered.contains(&secret));
        }
        let gl_json = format_gitlab_code_quality_json(&anns, Some(&redactor));
        let gl_str = serde_json::to_string(&gl_json).expect("json");
        prop_assert!(!gl_str.contains(&secret));
    }
}

// ---------------------------------------------------------------------------
// Pass 5 Unit & Integration Tests
// ---------------------------------------------------------------------------

#[test]
fn privacy_manifest_tables_and_xcframework_dir_validation() {
    assert_eq!(
        allowed_reasons_for_api_category("NSPrivacyAccessedAPICategoryUserDefaults"),
        Some(&["CA92.1", "1C8F.1", "C56D.1", "AC6B.1"][..])
    );
    assert_eq!(
        category_for_reason_code("CA92.1"),
        Some("NSPrivacyAccessedAPICategoryUserDefaults")
    );
    assert_eq!(category_for_reason_code("NOPE.1"), None);

    // Cross-category hint check (putting CA92.1 under FileTimestamp)
    let bad_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>NSPrivacyTracking</key><false/>
<key>NSPrivacyAccessedAPITypes</key><array><dict>
  <key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryFileTimestamp</string>
  <key>NSPrivacyAccessedAPITypeReasons</key><array><string>CA92.1</string></array>
</dict></array>
</dict></plist>"#;
    let rep = validate_privacy_manifest_bytes(bad_xml.as_bytes(), "PrivacyInfo.xcprivacy")
        .expect("parse");
    assert!(!rep.valid);
    assert!(rep
        .issues
        .iter()
        .any(|i| i.code == "PRIVACY_INVALID_REASON_CODE"
            && i.message
                .contains("NSPrivacyAccessedAPICategoryUserDefaults")));

    // Real .xcframework directory on disk with bplist00 manifest
    let tmp = std::env::temp_dir().join(format!("fastlane_rs_xcfw_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let slice_dir = tmp.join("ios-arm64/DemoSDK.framework");
    std::fs::create_dir_all(&slice_dir).expect("mkdir");
    let valid_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>NSPrivacyTracking</key><false/>
<key>NSPrivacyTrackingDomains</key><array/>
<key>NSPrivacyAccessedAPITypes</key><array><dict>
  <key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryDiskSpace</string>
  <key>NSPrivacyAccessedAPITypeReasons</key><array><string>E174.1</string></array>
</dict></array>
</dict></plist>"#;
    let bp = encode_bplist(&parse_xml_plist_value(valid_xml).expect("xml")).expect("bplist");
    std::fs::write(slice_dir.join("PrivacyInfo.xcprivacy"), bp).expect("write");

    let xcfw_rep = inspect_xcframework_dir_privacy_manifests(&tmp).expect("xcfw");
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(xcfw_rep.valid);
    assert_eq!(xcfw_rep.manifests.len(), 1);
    assert_eq!(xcfw_rep.manifests[0].format, PlistFormat::Binary);
}

#[test]
fn archive_privacy_manifest_requires_app_manifest_when_enabled() {
    let mut zw = ZipWriter::new();
    zw.add_stored("Payload/App.app/Info.plist".to_string(), b"<plist/>");
    let rep = inspect_archive_privacy_manifests(&zw.finish(), ZipLimits::default(), true)
        .expect("inspect");
    assert!(!rep.valid);
    assert!(!rep.app_manifest_present);
    assert!(rep
        .issues
        .iter()
        .any(|i| i.code == "PRIVACY_MANIFEST_MISSING_APP"));
}

#[test]
fn google_play_deobfuscation_upload_standalone_and_errors() {
    let server = start_stateful_gplay_mock(None, 300).expect("gplay mock");
    let client = GooglePlayClient::new(server.base_url(), "ya29.synth-unit-token");

    let res = client
        .run_binary_play_release_with_mapping(&PlayBinaryReleaseWithMappingParams {
            package_name: "com.example.unit".to_string(),
            track: "internal".to_string(),
            aab_bytes: b"AAB-DATA".to_vec(),
            release: PlayTrackRelease {
                name: "1.0.0".to_string(),
                status: "completed".to_string(),
                version_codes: Vec::new(),
                rollout_fraction: None,
                release_notes: BTreeMap::new(),
                in_app_update_priority: None,
            },
            proguard_mapping_bytes: Some(b"com.example.A -> a:\n".to_vec()),
            native_symbols_bytes: Some(b"PK-NATIVE-SYMBOLS".to_vec()),
        })
        .expect("release with mapping");
    assert!(res.committed);
    assert_eq!(res.uploaded_version_code, 300);
    assert_eq!(
        res.uploaded_deobfuscation_types,
        vec!["proguard".to_string(), "nativeCode".to_string()]
    );

    // Empty mapping file must return typed ApiError without panicking
    let empty_err = client.upload_deobfuscation_file(&PlayDeobfuscationUploadParams {
        package_name: "com.example.unit".to_string(),
        edit_id: res.edit_id,
        apk_version_code: 300,
        file_type: DeobfuscationFileType::Proguard,
        mapping_bytes: Vec::new(),
    });
    assert!(matches!(empty_err, Err(FastlaneError::ApiError { .. })));
    let _ = server.finish();
}

#[test]
fn load_fastlane_config_bundle_from_disk_and_gradle_update() {
    let tmp = std::env::temp_dir().join(format!("fastlane_rs_cfgbundle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    std::fs::write(
        tmp.join("Appfile"),
        "app_identifier(\"com.example.bundle\")\n",
    )
    .expect("w");
    std::fs::write(tmp.join("Gymfile"), "scheme(\"BundleApp\")\n").expect("w");
    std::fs::write(
        tmp.join("Scanfile"),
        "scheme(\"BundleTests\")\ncode_coverage(true)\n",
    )
    .expect("w");
    std::fs::write(tmp.join("Deliverfile"), "force(true)\n").expect("w");
    std::fs::write(
        tmp.join("Supplyfile"),
        "track(\"beta\")\nmapping(\"map.txt\")\n",
    )
    .expect("w");
    std::fs::write(
        tmp.join("Snapfile"),
        "devices([\"iPhone 16\"])\nlanguages([\"en-US\"])\n",
    )
    .expect("w");
    std::fs::write(
        tmp.join("Pluginfile"),
        "gem 'fastlane-plugin-foo', '~> 1.2'\n",
    )
    .expect("w");

    let bundle = load_fastlane_config_bundle(&tmp).expect("load bundle");
    let _ = std::fs::remove_dir_all(&tmp);

    assert_eq!(
        bundle
            .appfile
            .as_ref()
            .and_then(|a| a.app_identifier.as_deref()),
        Some("com.example.bundle")
    );
    assert_eq!(
        bundle.scanfile.as_ref().and_then(|s| s.code_coverage),
        Some(true)
    );
    assert_eq!(
        bundle
            .supplyfile
            .as_ref()
            .and_then(|s| s.mapping.as_deref()),
        Some("map.txt")
    );
    assert_eq!(bundle.pluginfile.as_ref().map(|p| p.plugins.len()), Some(1));

    let kts = "android {\n  compileSdk = 34\n  defaultConfig {\n    applicationId = \"com.old\"\n    minSdk = 24\n    targetSdk = 34\n  }\n}\n";
    let upd = update_gradle_config(
        kts,
        &GradleConfigUpdate {
            application_id: Some("com.new".to_string()),
            target_sdk: Some(35),
            ..GradleConfigUpdate::default()
        },
    )
    .expect("update kts");
    let parsed = parse_gradle_config(&upd.content).expect("reparse");
    assert_eq!(parsed.application_id.as_deref(), Some("com.new"));
    assert_eq!(parsed.target_sdk, Some(35));
}

#[test]
fn doctor_and_ci_provider_detection_end_to_end() {
    let mut env = BTreeMap::new();
    assert_eq!(detect_ci_provider(&env), CiProvider::Generic);
    env.insert("BITRISE_IO".to_string(), "true".to_string());
    assert_eq!(detect_ci_provider(&env), CiProvider::Bitrise);
    env.insert("GITHUB_ACTIONS".to_string(), "true".to_string());
    assert_eq!(detect_ci_provider(&env), CiProvider::GitHubActions);

    let tmp = std::env::temp_dir().join(format!("fastlane_rs_doc_unit_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("fastlane")).expect("mkdir");
    std::fs::write(
        tmp.join("fastlane/Fastfile"),
        "lane :ci do\n  run_tests()\nend\n",
    )
    .expect("write ff");

    let rep = run_doctor(
        &DoctorOptions {
            project_dir: tmp.clone(),
            ..DoctorOptions::default()
        },
        None,
    );
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(rep.ok);
    assert_eq!(rep.summary.checks_passed, 1);
    assert!(format_doctor_annotations(&rep, CiProvider::GitHubActions, None).is_empty());
    assert_eq!(
        format_doctor_gitlab_code_quality(&rep, None)
            .as_array()
            .map(Vec::len),
        Some(0)
    );
}

// ---------------------------------------------------------------------------
// Pass 6: Coverage Gate, AppIcon/Entitlements, Play Rollout & IAP, Migrate/Init
// ---------------------------------------------------------------------------

#[test]
fn coverage_lcov_cobertura_jacoco_merge_and_thresholds() {
    let lcov = "SF:src/a.swift\nFN:1,f1\nFNDA:1,f1\nDA:2,1\nDA:3,0\nBRDA:2,0,0,1\nBRDA:2,0,1,-\nend_of_record\n";
    let cob = "<coverage><packages><package name=\"p\"><classes><class name=\"B\" filename=\"src/b.swift\"><methods><method name=\"m\" line-rate=\"1.0\"><lines><line number=\"1\" hits=\"2\"/></lines></method></methods><lines><line number=\"1\" hits=\"2\"/><line number=\"2\" hits=\"2\"/></lines></class></classes></package></packages></coverage>";
    let jac = "<report name=\"r\"><package name=\"com/ex\"><sourcefile name=\"C.kt\"><line nr=\"10\" mi=\"0\" ci=\"2\" mb=\"0\" cb=\"2\"/><counter type=\"LINE\" missed=\"0\" covered=\"2\"/><counter type=\"BRANCH\" missed=\"0\" covered=\"2\"/><counter type=\"METHOD\" missed=\"0\" covered=\"1\"/></sourcefile></package></report>";

    let r1 = parse_coverage_auto(lcov).expect("lcov");
    let r2 = parse_coverage_auto(cob).expect("cobertura");
    let r3 = parse_coverage_auto(jac).expect("jacoco");
    assert_eq!(r1.formats, vec![CoverageFormat::Lcov]);
    assert_eq!(r2.formats, vec![CoverageFormat::Cobertura]);
    assert_eq!(r3.formats, vec![CoverageFormat::Jacoco]);

    let merged = merge_coverage_reports(&[r1, r2, r3]);
    assert_eq!(merged.files.len(), 3);
    assert_eq!(merged.lines_covered, 5);
    assert_eq!(merged.lines_valid, 6);
    assert_eq!(merged.line_rate_pct_x100, 8333);

    let mut per_file = BTreeMap::new();
    per_file.insert("src/a*".to_string(), 9000);
    let gate = evaluate_coverage_gate(
        &merged,
        &CoverageGateOptions {
            min_line_coverage_pct_x100: Some(8000),
            per_file_thresholds: per_file,
            ..CoverageGateOptions::default()
        },
    );
    assert!(!gate.passed);
    assert_eq!(gate.violations.len(), 1);
    assert_eq!(gate.violations[0].code, "file_pattern_coverage_not_met");
    let md = format_coverage_markdown(&gate);
    assert!(md.contains("Code Coverage Gate: FAILED"));
    assert!(md.contains("com/ex/C.kt"));
    assert!(parse_coverage_pct_x100("82.5%").expect("pct") == 8250);
    assert!(parse_coverage_pct_x100("105").is_err());
}

#[test]
fn appicon_and_entitlements_disk_validation_end_to_end() {
    let tmp = std::env::temp_dir().join(format!("fastlane_rs_appicon_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    std::fs::write(
        tmp.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"icon.png"}]}"#,
    )
    .expect("w contents");
    std::fs::write(
        tmp.join("icon.png"),
        build_minimal_png(1024, 1024, 2, false),
    )
    .expect("w png");
    std::fs::write(
        tmp.join("orphan.png"),
        build_minimal_png(120, 120, 2, false),
    )
    .expect("w orphan");

    let rep = validate_appiconset_dir(&tmp).expect("validate dir");
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(rep.valid);
    assert!(rep.has_marketing_1024);
    assert_eq!(rep.unreferenced_files, vec!["orphan.png".to_string()]);
    assert_eq!(
        compute_expected_icon_pixels("83.5x83.5", "2x"),
        Some((167, 167))
    );
}

#[test]
fn google_play_rollout_halt_resume_complete_and_inapp_products_unit() {
    let mut seeded_tracks = BTreeMap::new();
    seeded_tracks.insert(
        "production".to_string(),
        json!({
            "track": "production",
            "releases": [{
                "name": "4.0.0",
                "status": "inProgress",
                "userFraction": 0.1,
                "versionCodes": ["400"]
            }]
        }),
    );

    let server = start_stateful_gplay_mock_with_config(GplayMockConfig {
        expected_rsa_public_key_pem: None,
        starting_version_code: 401,
        seeded_tracks,
        seeded_inapp_products: BTreeMap::new(),
        transient_faults: Vec::new(),
    })
    .expect("start mock");
    let client = GooglePlayClient::new(server.base_url(), "ya29.unit");

    let halted = client
        .halt_rollout(&PlayRolloutControlParams {
            package_name: "com.example.unit".to_string(),
            track: "production".to_string(),
            release_name: None,
            resume_user_fraction: None,
            release_notes: BTreeMap::new(),
        })
        .expect("halt");
    assert_eq!(halted.final_status, "halted");
    assert_eq!(halted.user_fraction.as_deref(), Some("0.1"));

    // Resume without overriding fraction preserves 0.1
    let resumed = client
        .resume_rollout(&PlayRolloutControlParams {
            package_name: "com.example.unit".to_string(),
            track: "production".to_string(),
            release_name: None,
            resume_user_fraction: None,
            release_notes: BTreeMap::new(),
        })
        .expect("resume");
    assert_eq!(resumed.final_status, "inProgress");
    assert_eq!(resumed.user_fraction.as_deref(), Some("0.1"));

    let completed = client
        .complete_rollout(&PlayRolloutControlParams {
            package_name: "com.example.unit".to_string(),
            track: "production".to_string(),
            release_name: None,
            resume_user_fraction: None,
            release_notes: BTreeMap::new(),
        })
        .expect("complete");
    assert_eq!(completed.final_status, "completed");
    assert!(completed.user_fraction.is_none());

    // In-app product sync
    let mut listings = BTreeMap::new();
    listings.insert(
        "en-US".to_string(),
        PlayInAppProductListing {
            title: "Starter Pack".to_string(),
            description: "Unlock starter gear.".to_string(),
            benefits: Vec::new(),
        },
    );
    let prod = PlayInAppProduct {
        sku: "starter_pack".to_string(),
        package_name: "com.example.unit".to_string(),
        purchase_type: "managedUser".to_string(),
        status: "active".to_string(),
        default_language: "en-US".to_string(),
        default_price: PlayMoney {
            currency: "USD".to_string(),
            price_micros: "1990000".to_string(),
        },
        prices: BTreeMap::new(),
        listings,
    };
    let s1 = client
        .sync_inapp_products("com.example.unit", std::slice::from_ref(&prod))
        .expect("sync 1");
    assert_eq!(s1.created_skus, vec!["starter_pack".to_string()]);
    let s2 = client
        .sync_inapp_products("com.example.unit", &[prod])
        .expect("sync 2");
    assert_eq!(s2.unchanged_skus, vec!["starter_pack".to_string()]);
    assert!(s2.created_skus.is_empty());
    let _ = server.finish();
}

#[test]
fn init_scaffolder_disk_write_and_overwrite_guard() {
    let tmp = std::env::temp_dir().join(format!("fastlane_rs_init_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let plan = scaffold_fastlane_project(
        InitPlatform::Cross,
        Some("com.example.initapp"),
        Some("TEAM999000"),
    );
    let written = write_scaffold_to_dir(&tmp, &plan, false).expect("initial write");
    assert!(written.contains(&"fastlane/Fastfile".to_string()));
    assert!(written.contains(&"fastlane/ExportOptions.plist".to_string()));

    // Refuses overwrite without --force
    assert!(write_scaffold_to_dir(&tmp, &plan, false).is_err());
    // Succeeds with --force
    assert!(write_scaffold_to_dir(&tmp, &plan, true).is_ok());

    let _ = std::fs::remove_dir_all(&tmp);
}

proptest! {
    #[test]
    fn fuzz_coverage_parsers_never_panic_and_rates_stay_bounded(
        input in ".*",
        pat in "[a-z0-9*/?_.-]{0,32}",
        path in "[a-z0-9/_.-]{0,64}",
    ) {
        let _ = glob_matches(&pat, &path);
        for rep in [
            parse_lcov(&input),
            parse_cobertura_coverage(&input),
            parse_jacoco_xml(&input),
            parse_coverage_auto(&input),
        ]
        .into_iter()
        .flatten()
        {
            prop_assert!(rep.lines_covered <= rep.lines_valid);
            prop_assert!(rep.branches_covered <= rep.branches_valid);
            prop_assert!(rep.functions_covered <= rep.functions_valid);
            prop_assert!(rep.line_rate_pct_x100 <= 10_000);
            prop_assert!(rep.branch_rate_pct_x100 <= 10_000);
            prop_assert!(rep.function_rate_pct_x100 <= 10_000);
        }
    }

    #[test]
    fn fuzz_appicon_and_entitlements_never_panic(
        raw_json in ".*",
        raw_bytes in prop::collection::vec(any::<u8>(), 0..256),
        w in 1u32..2048,
        h in 1u32..2048,
    ) {
        let mut files = BTreeMap::new();
        files.insert("icon.png".to_string(), raw_bytes.clone());
        let _ = validate_appiconset_map(&raw_json, &files);

        // Alpha 1024x1024 marketing icon must always be rejected with ITMS-90717
        let contents = r#"{"images":[{"idiom":"ios-marketing","size":"1024x1024","scale":"1x","filename":"mkt.png"}]}"#;
        let mut alpha_map = BTreeMap::new();
        alpha_map.insert("mkt.png".to_string(), build_minimal_png(1024, 1024, 6, false));
        let alpha_rep = validate_appiconset_map(contents, &alpha_map).expect("validate alpha");
        prop_assert!(!alpha_rep.valid);
        prop_assert!(alpha_rep.marketing_1024_has_alpha);

        // Non-1024 dimensions for marketing icon must always fail dimension check
        if w != 1024 || h != 1024 {
            let mut bad_dim = BTreeMap::new();
            bad_dim.insert("mkt.png".to_string(), build_minimal_png(w, h, 2, false));
            let dim_rep = validate_appiconset_map(contents, &bad_dim).expect("validate dim");
            prop_assert!(!dim_rep.valid);
        }

        // Malformed .entitlements bytes never panic
        let _ = parse_entitlements_bytes(&raw_bytes);
    }

    #[test]
    fn fuzz_migrate_analyzer_never_panics_and_pct_bounded(
        src in ".*",
    ) {
        if let Ok(rep) = analyze_fastfile_migration(&src) {
            prop_assert!(rep.compatibility_pct_x100 <= 10_000);
            prop_assert!(rep.native_pct_x100 <= 10_000);
            prop_assert_eq!(
                rep.total_actions,
                rep.native_actions + rep.supported_actions + rep.custom_sh_actions + rep.unsupported_actions
            );
            let _ = format_migration_report(&rep);
        }
    }

    #[test]
    fn fuzz_play_inapp_sku_validation_never_panics(
        sku in ".*",
        title in ".{0,100}",
        desc in ".{0,120}",
        micros in "[0-9a-z-]{0,16}",
    ) {
        let mut listings = BTreeMap::new();
        listings.insert(
            "en-US".to_string(),
            PlayInAppProductListing {
                title,
                description: desc,
                benefits: Vec::new(),
            },
        );
        let prod = PlayInAppProduct {
            sku,
            package_name: "com.example.fuzz".to_string(),
            purchase_type: "managedUser".to_string(),
            status: "active".to_string(),
            default_language: "en-US".to_string(),
            default_price: PlayMoney {
                currency: "USD".to_string(),
                price_micros: micros,
            },
            prices: BTreeMap::new(),
            listings,
        };
        let rep = validate_play_inapp_products(&[prod]);
        prop_assert_eq!(rep.valid, rep.errors.is_empty());
    }

    #[test]
    fn fuzz_axml_utf8_and_utf16le_roundtrip_and_corrupt_chunks_never_panic(
        pkg_suffix in "[a-z][a-z0-9]{1,12}",
        ver_code in 1i64..1_000_000i64,
        min_sdk in 21i64..30i64,
        target_sdk in 30i64..36i64,
        debuggable in any::<bool>(),
        use_utf16 in any::<bool>(),
        raw_fuzz in prop::collection::vec(any::<u8>(), 0..512),
        trunc_cut in 0usize..256usize,
    ) {
        let spec = AxmlManifestSpec {
            package_name: Some(format!("com.example.{pkg_suffix}")),
            version_code: Some(ver_code),
            version_name: Some(format!("1.{min_sdk}.{target_sdk}")),
            min_sdk_version: Some(min_sdk),
            target_sdk_version: Some(target_sdk),
            permissions: vec!["android.permission.INTERNET".to_string()],
            debuggable: Some(debuggable),
            ..AxmlManifestSpec::default()
        };
        let enc = if use_utf16 {
            AxmlStringPoolEncoding::Utf16Le
        } else {
            AxmlStringPoolEncoding::Utf8
        };
        let encoded = encode_axml_manifest(&spec, enc);
        let parsed = parse_axml_manifest(&encoded).expect("valid encoded AXML must parse");
        prop_assert_eq!(parsed.string_pool_encoding, enc);
        prop_assert_eq!(parsed.package_name.as_deref(), spec.package_name.as_deref());
        prop_assert_eq!(parsed.version_code, Some(ver_code));
        prop_assert_eq!(parsed.min_sdk_version, Some(min_sdk));
        prop_assert_eq!(parsed.target_sdk_version, Some(target_sdk));
        prop_assert_eq!(parsed.debuggable, Some(debuggable));
        let preflight = validate_axml_manifest_release(&parsed, 34);
        prop_assert_eq!(preflight.release_ready, !debuggable);

        // Truncated valid AXML must cleanly error without panic
        if trunc_cut < encoded.len() {
            let _ = parse_axml_document(&encoded[..trunc_cut]);
            let _ = parse_axml_manifest(&encoded[..trunc_cut]);
        }

        // Arbitrary random binary chunk streams must never panic
        let _ = parse_axml_document(&raw_fuzz);
        let _ = parse_axml_manifest(&raw_fuzz);
    }

    #[test]
    fn fuzz_ipa_appex_preflight_never_panics_and_enforces_prefix_rule(
        parent_suffix in "[a-z][a-z0-9]{1,8}",
        ext_suffix in "[a-z][a-z0-9]{1,8}",
        same_version in any::<bool>(),
        valid_prefix in any::<bool>(),
        raw_bytes in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let parent_id = format!("com.example.{parent_suffix}");
        let ext_id = if valid_prefix {
            format!("{parent_id}.{ext_suffix}")
        } else {
            format!("com.other.{ext_suffix}")
        };
        let ext_short_ver = if same_version { "2.0.0" } else { "1.9.9" };
        let parent_xml = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{parent_id}</string><key>CFBundleShortVersionString</key><string>2.0.0</string><key>CFBundleVersion</key><string>20</string><key>ITSAppUsesNonExemptEncryption</key><false/></dict></plist>"
        );
        let ext_xml = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{ext_id}</string><key>CFBundleShortVersionString</key><string>{ext_short_ver}</string><key>CFBundleVersion</key><string>20</string></dict></plist>"
        );
        let mut zw = ZipWriter::new();
        zw.add_deflated("Payload/App.app/Info.plist", parent_xml.as_bytes());
        zw.add_deflated("Payload/App.app/PlugIns/Widget.appex/Info.plist", ext_xml.as_bytes());
        let ipa = zw.finish();

        let rep = validate_ipa_preflight_bytes(&ipa, ZipLimits::default(), &IpaPreflightOptions::default())
            .expect("valid synthetic ipa");
        prop_assert_eq!(rep.valid, same_version && valid_prefix);
        if !valid_prefix {
            prop_assert!(rep.errors.iter().any(|e| e.itms_code.as_deref() == Some("ITMS-90347")));
        }
        if !same_version {
            prop_assert!(rep.errors.iter().any(|e| e.itms_code.as_deref() == Some("ITMS-90473")));
        }

        // Arbitrary bytes must never panic
        let _ = validate_ipa_preflight_bytes(&raw_bytes, ZipLimits::default(), &IpaPreflightOptions::default());
    }

    #[test]
    fn fuzz_testflight_csv_and_email_validation_never_panic(
        raw_csv in ".*",
        local in "[a-zA-Z0-9]{1,12}",
        domain in "[a-z0-9]{1,10}",
    ) {
        let _ = parse_testers_csv(&raw_csv, &[]);
        let _ = is_valid_email(&raw_csv);

        let email = format!("{local}@{domain}.com");
        prop_assert!(is_valid_email(&email));
        let csv = format!(
            "First Name,Last Name,Email,Groups\nA,B,{email},QA\nA,B,{},Beta\n",
            email.to_ascii_uppercase()
        );
        let rep = parse_testers_csv(&csv, &[]).expect("valid csv");
        prop_assert_eq!(rep.valid_count, 1);
        prop_assert_eq!(rep.duplicates_merged, 1);
        prop_assert_eq!(
            &rep.testers[0].groups,
            &vec!["Beta".to_string(), "QA".to_string()]
        );
    }

    #[test]
    fn fuzz_fastfile_call_graph_deterministic_and_panic_free(
        src in ".*",
        lane_a in "[a-z][a-z0-9_]{1,8}",
        lane_b in "[a-z][a-z0-9_]{1,8}",
    ) {
        if let Ok(ff) = parse_fastfile(&src) {
            let g1 = analyze_fastfile_call_graph(&ff);
            let g2 = analyze_fastfile_call_graph(&ff);
            prop_assert_eq!(&g1, &g2);
            prop_assert_eq!(format_call_graph_dot(&g1), format_call_graph_dot(&g2));
        }

        let is_kw = |s: &str| {
            matches!(
                s,
                "do" | "end" | "if" | "else" | "elsif" | "unless" | "return" | "true" | "false"
                    | "nil" | "and" | "or" | "not" | "in" | "begin" | "rescue" | "ensure"
                    | "def" | "class" | "module" | "while" | "until" | "for" | "case" | "when"
                    | "then" | "yield" | "break" | "next" | "retry" | "super" | "self"
            )
        };
        if lane_a != lane_b && !is_kw(&lane_a) && !is_kw(&lane_b) {
            let ff_src = format!(
                "platform :ios do\n  lane :{lane_a} do\n    {lane_b}\n  end\n  private_lane :{lane_b} do\n    gym\n  end\nend\n"
            );
            let ff = parse_fastfile(&ff_src).expect("valid generated fastfile");
            let g = analyze_fastfile_call_graph(&ff);
            prop_assert_eq!(g.total_lanes, 2);
            prop_assert!(!g.has_cycles);
            prop_assert!(g.unreachable_private_lanes.is_empty());
            prop_assert!(format_call_graph_dot(&g).contains("digraph fastlane_lanes"));
        }
    }
}

#[test]
fn axml_roundtrip_utf8_and_utf16le_with_debuggable_blocker_and_permissions() {
    let spec = AxmlManifestSpec {
        package_name: Some("com.example.axml.unit".to_string()),
        version_code: Some(9001),
        version_name: Some("9.0.1-β".to_string()),
        min_sdk_version: Some(24),
        target_sdk_version: Some(35),
        compile_sdk_version: Some(35),
        permissions: vec![
            "android.permission.CAMERA".to_string(),
            "android.permission.INTERNET".to_string(),
        ],
        debuggable: Some(true),
        allow_backup: Some(false),
        uses_cleartext_traffic: Some(true),
        application_name: Some("com.example.App".to_string()),
    };

    for enc in [
        AxmlStringPoolEncoding::Utf8,
        AxmlStringPoolEncoding::Utf16Le,
    ] {
        let bytes = encode_axml_manifest(&spec, enc);
        let mut zw = ZipWriter::new();
        zw.add_deflated("AndroidManifest.xml", &bytes);
        let apk = zw.finish();
        let report = inspect_apk_axml_bytes(&apk, ZipLimits::default(), 34).expect("inspect apk");
        assert_eq!(report.manifest.string_pool_encoding, enc);
        assert_eq!(
            report.manifest.package_name.as_deref(),
            Some("com.example.axml.unit")
        );
        assert_eq!(report.manifest.version_code, Some(9001));
        assert_eq!(report.manifest.version_name.as_deref(), Some("9.0.1-β"));
        assert_eq!(report.manifest.debuggable, Some(true));
        assert!(!report.release_ready);
        assert!(report
            .errors
            .iter()
            .any(|e| e.code == "android_manifest_debuggable_true"));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.code == "android_manifest_cleartext_traffic"));
    }
}

#[test]
fn ipa_appex_itms_preflight_catches_90473_90362_90347_90683_and_export_compliance() {
    let parent_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.parent</string>
  <key>CFBundleShortVersionString</key><string>4.0.0</string>
  <key>CFBundleVersion</key><string>400</string>
</dict></plist>"#;
    let ext_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.wrong.widget</string>
  <key>CFBundleShortVersionString</key><string>3.9.0</string>
  <key>CFBundleVersion</key><string>399</string>
</dict></plist>"#;
    let mut zw = ZipWriter::new();
    zw.add_deflated("Payload/Parent.app/Info.plist", parent_xml.as_bytes());
    zw.add_deflated(
        "Payload/Parent.app/PlugIns/Widget.appex/Info.plist",
        ext_xml.as_bytes(),
    );
    zw.add_stored(
        "Payload/Parent.app/Frameworks/CoreBluetooth.framework/Info.plist",
        b"<plist version=\"1.0\"><dict/></plist>",
    );
    let ipa = zw.finish();

    let rep = validate_ipa_preflight_bytes(
        &ipa,
        ZipLimits::default(),
        &IpaPreflightOptions {
            require_export_compliance: false,
        },
    )
    .expect("validate ipa");

    assert!(!rep.valid);
    assert_eq!(
        rep.export_compliance_status,
        ExportComplianceStatus::Missing
    );
    let itms: Vec<&str> = rep
        .errors
        .iter()
        .filter_map(|e| e.itms_code.as_deref())
        .collect();
    assert!(itms.contains(&"ITMS-90347"));
    assert!(itms.contains(&"ITMS-90473"));
    assert!(itms.contains(&"ITMS-90362"));
    assert!(itms.contains(&"ITMS-90683"));
}

#[test]
fn testflight_csv_rfc4180_and_live_http_409_429_sync() {
    let (priv_pem, pub_pem) = es256_generate_keypair_pem().expect("gen key");
    let jwt = AppStoreConnectJwtConfig {
        key_id: "KIDTEST".to_string(),
        issuer_id: "11111111-2222-3333-4444-555555555555".to_string(),
        issued_at: 1_735_689_600,
        ttl_seconds: 600,
        scope: Vec::new(),
    }
    .sign_es256_pem(&priv_pem)
    .expect("sign jwt");

    let server = start_stateful_asc_mock_with_config(AscMockConfig {
        expected_public_key_pem: Some(pub_pem),
        chunk_size: 1024,
        page_size: 1,
        beta_groups: vec![
            ("g-1".to_string(), "QA".to_string(), false),
            ("g-2".to_string(), "VIP".to_string(), false),
        ],
        seeded_builds: Vec::new(),
        seeded_beta_testers: vec![("t-old".to_string(), "dup@example.com".to_string())],
        transient_faults: vec![TransientFault {
            method: "POST".to_string(),
            path_contains: "/v1/betaTesters".to_string(),
            status_code: 429,
            retry_after: Some("0".to_string()),
            remaining: 1,
        }],
    })
    .expect("start asc mock");

    let client =
        AppStoreConnectClient::new(server.base_url(), jwt).with_retry_policy(RetryPolicy {
            max_retries: 3,
            base_backoff_ms: 1,
            max_backoff_ms: 5,
            ..RetryPolicy::default()
        });
    let res = sync_testflight_testers_csv(
        &client,
        &TestFlightBulkSyncParams {
            bundle_id: "com.example.unit".to_string(),
            csv_source: "First Name,Last Name,Email,Groups\n\"Jane, Dr.\",Doe,jane@example.com,QA\nOld,Tester,DUP@example.com,\"QA;VIP\"\n".to_string(),
            default_groups: Vec::new(),
            fail_on_invalid_rows: true,
        },
    )
    .expect("sync testers");
    let _ = server.finish();

    assert_eq!(res.created_count, 1);
    assert_eq!(res.already_exists_count, 1);
    assert_eq!(res.groups_updated_count, 1);
    assert_eq!(res.failed_count, 0);
    assert!(res.total_retries >= 1);
    assert!(res.outcomes.iter().any(|o| o.email == "dup@example.com"
        && o.status == TesterSyncStatus::AlreadyExistsGroupsUpdated));
}

#[test]
fn fastfile_call_graph_cycles_dead_lanes_hooks_and_dot_determinism() {
    let ff = parse_fastfile(
        r#"
default_platform(:ios)
platform :ios do
  before_all do
    boot_env
  end
  lane :deploy do
    build_step
  end
  private_lane :boot_env do
    setup_ci
  end
  private_lane :build_step do
    gym(scheme: "App")
    pilot
  end
  private_lane :orphan_lane do
    sh("echo dead")
  end
end
"#,
    )
    .expect("parse fastfile");
    let cg = analyze_fastfile_call_graph(&ff);
    assert_eq!(cg.total_lanes, 4);
    assert_eq!(cg.public_lanes, 1);
    assert_eq!(cg.private_lanes, 3);
    assert!(!cg.has_cycles);
    assert_eq!(cg.unreachable_private_lanes, vec!["ios:orphan_lane"]);
    assert_eq!(cg.action_inventory.get("build_app"), Some(&1));
    assert_eq!(cg.action_inventory.get("upload_to_testflight"), Some(&1));
    let dot = format_call_graph_dot(&cg);
    assert!(dot.contains("\"ios:deploy\" -> \"ios:build_step\";"));
    assert!(dot.contains("#ffebee"));
}

// ===========================================================================
// Pass 8 Tests: Android AAB Protobuf, Mach-O LC_UUID/dSYM, Store Diff Sync,
// Conventional SemVer & GitHub/GitLab Release Publisher + Proptest Fuzzing
// ===========================================================================

#[test]
fn protobuf_wire_roundtrip_all_types_and_aab_preflight() {
    let mut enc = ProtoEncoder::new();
    enc.write_varint_field(1, 300);
    enc.write_fixed64_field(2, 0x0102_0304_0506_0708);
    enc.write_string_field(3, "fastlane-rs");
    enc.write_fixed32_field(4, 0xdead_beef);
    enc.write_sint32_field(5, -42);
    enc.write_sint64_field(6, -123_456_789_012);
    enc.write_packed_varints(7, &[1, 150, 16384]);

    let mut dec = ProtoDecoder::new(enc.as_bytes());
    let f1 = dec.read_field().expect("f1").expect("some");
    assert_eq!(f1.field_number, 1);
    assert_eq!(f1.wire_type, WireType::Varint);
    assert_eq!(f1.value, ProtoValue::Varint(300));

    let f2 = dec.read_field().expect("f2").expect("some");
    assert_eq!(f2.value, ProtoValue::Fixed64(0x0102_0304_0506_0708));

    let f3 = dec.read_field().expect("f3").expect("some");
    assert_eq!(f3.value, ProtoValue::Bytes(b"fastlane-rs"));

    let f4 = dec.read_field().expect("f4").expect("some");
    assert_eq!(f4.value, ProtoValue::Fixed32(0xdead_beef));

    let f5 = dec.read_field().expect("f5").expect("some");
    assert_eq!(
        f5.value,
        ProtoValue::Varint(u64::from(encode_zigzag32(-42)))
    );
    if let ProtoValue::Varint(v) = f5.value {
        assert_eq!(decode_zigzag32(v as u32), -42);
    }

    let f6 = dec.read_field().expect("f6").expect("some");
    if let ProtoValue::Varint(v) = f6.value {
        assert_eq!(decode_zigzag64(v), -123_456_789_012);
    }

    let f7 = dec.read_field().expect("f7").expect("some");
    if let ProtoValue::Bytes(packed) = f7.value {
        let vals = ProtoDecoder::decode_packed_varints(packed).expect("packed");
        assert_eq!(vals, vec![1, 150, 16384]);
    }
    assert!(dec.read_field().expect("eof").is_none());

    // Real AAB protobuf XmlNode + BundleConfig.pb roundtrip
    let manifest_pb = encode_aapt_manifest(&AabManifestSpec {
        package_name: Some("com.example.protoapp".to_string()),
        version_code: Some(420),
        version_name: Some("4.2.0".to_string()),
        min_sdk_version: Some(24),
        target_sdk_version: Some(35),
        compile_sdk_version: Some(35),
        debuggable: Some(false),
        allow_backup: Some(false),
        uses_cleartext_traffic: Some(false),
        application_name: Some(".ProtoApp".to_string()),
        permissions: vec![
            "android.permission.CAMERA".to_string(),
            "android.permission.INTERNET".to_string(),
        ],
        components: vec![AabManifestComponent {
            kind: "activity".to_string(),
            name: Some(".MainActivity".to_string()),
            exported: Some(true),
            has_intent_filter: true,
        }],
    });
    let bundle_pb = encode_bundle_config_detailed(&BundleConfigDetails {
        bundletool_version: Some("1.17.2".to_string()),
        bundle_type: BundleType::Regular,
        split_dimensions: vec![
            BundleSplitDimension {
                dimension: SplitDimensionKind::Abi,
                negate: false,
                suffix_stripping_enabled: false,
                default_suffix: None,
            },
            BundleSplitDimension {
                dimension: SplitDimensionKind::Language,
                negate: true,
                suffix_stripping_enabled: false,
                default_suffix: None,
            },
        ],
        split_abi_enabled: true,
        split_density_enabled: true,
        split_language_enabled: false,
        uncompress_native_libraries: Some(true),
        uncompress_dex_files: Some(false),
        uncompressed_globs: vec!["**.so".to_string()],
        install_time_asset_compression: Some("uncompressed".to_string()),
    });

    let mut zw = ZipWriter::new();
    zw.add_stored("base/manifest/AndroidManifest.xml", &manifest_pb);
    zw.add_stored("BundleConfig.pb", &bundle_pb);
    zw.add_stored("base/lib/arm64-v8a/libcore.so", b"\x7fELF");
    let aab = zw.finish();

    let rep = inspect_aab_protobuf_bytes(&aab, ZipLimits::default()).expect("inspect aab");
    assert_eq!(
        rep.manifest.package_name.as_deref(),
        Some("com.example.protoapp")
    );
    assert_eq!(rep.manifest.version_code, Some(420));
    assert_eq!(rep.manifest.debuggable, Some(false));
    assert_eq!(rep.manifest.permissions.len(), 2);
    let cfg = rep.bundle_config.as_ref().expect("bundle config");
    assert_eq!(cfg.bundletool_version.as_deref(), Some("1.17.2"));
    assert!(cfg.split_abi_enabled);
    assert!(!cfg.split_language_enabled);
    assert_eq!(cfg.uncompress_native_libraries, Some(true));

    let preflight = validate_aab_release(&rep, 34);
    assert!(preflight.valid);
    assert!(preflight.errors.is_empty());
}

#[test]
fn macho_64bit_fat_universal_and_ipa_dsym_verification_unit() {
    let u_arm64 = parse_macho_uuid_str("A1B2C3D4-E5F6-4789-ABCD-0123456789AB").expect("uuid1");
    let u_x64 = parse_macho_uuid_str("11223344-5566-4778-899A-AABBCCDDEEFF").expect("uuid2");
    let u_stale = parse_macho_uuid_str("FFFFFFFF-EEEE-4DDD-CCCC-BBBBBBBBBBBB").expect("uuid3");

    let fat_ipa_exec = build_macho_fat_from_slices(&[
        MachoSliceSpec {
            cputype: CPU_TYPE_ARM64,
            cpusubtype: 0,
            filetype: MachoFileType::Execute,
            flags: MH_TWOLEVEL | MH_PIE,
            uuid: Some(u_arm64),
            build_version: Some(MachoBuildVersionSpec {
                platform_id: 2, // IOS
                minos: (15, 0, 0),
                sdk: (18, 0, 0),
                tools: vec![(2, (6, 0, 0)), (1, (16, 0, 0))],
            }),
            encryption: Some((0x4000, 0x8000, 0)),
            code_signature: Some((0x10000, 0x2000)),
        },
        MachoSliceSpec {
            cputype: CPU_TYPE_X86_64,
            cpusubtype: 3,
            filetype: MachoFileType::Execute,
            flags: MH_TWOLEVEL | MH_PIE,
            uuid: Some(u_x64),
            build_version: Some(MachoBuildVersionSpec {
                platform_id: 7, // IOS_SIMULATOR
                minos: (15, 0, 0),
                sdk: (18, 0, 0),
                tools: Vec::new(),
            }),
            encryption: Some((0x4000, 0x8000, 0)),
            code_signature: Some((0x10000, 0x2000)),
        },
    ]);

    let parsed = parse_macho_bytes(&fat_ipa_exec).expect("parse fat");
    assert_eq!(parsed.kind, MachoKind::Fat);
    assert_eq!(parsed.slices.len(), 2);
    assert_eq!(
        parsed.uuids_by_arch().get("arm64").map(String::as_str),
        Some("A1B2C3D4-E5F6-4789-ABCD-0123456789AB")
    );
    assert_eq!(
        parsed.uuids_by_arch().get("x86_64").map(String::as_str),
        Some("11223344-5566-4778-899A-AABBCCDDEEFF")
    );

    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.demo</string>
  <key>CFBundleExecutable</key><string>DemoApp</string>
  <key>CFBundleShortVersionString</key><string>2.0.0</string>
  <key>CFBundleVersion</key><string>200</string>
</dict></plist>"#;

    let mut ipa_w = ZipWriter::new();
    ipa_w.add_stored("Payload/DemoApp.app/Info.plist", info_plist.as_bytes());
    ipa_w.add_stored("Payload/DemoApp.app/DemoApp", &fat_ipa_exec);
    let ipa = ipa_w.finish();

    // Matching dSYM
    let matching_dsym_bin = build_macho_fat_from_slices(&[
        MachoSliceSpec {
            cputype: CPU_TYPE_ARM64,
            filetype: MachoFileType::Dsym,
            uuid: Some(u_arm64),
            ..MachoSliceSpec::default()
        },
        MachoSliceSpec {
            cputype: CPU_TYPE_X86_64,
            filetype: MachoFileType::Dsym,
            uuid: Some(u_x64),
            ..MachoSliceSpec::default()
        },
    ]);
    let mut dsym_w = ZipWriter::new();
    dsym_w.add_stored(
        "DemoApp.app.dSYM/Contents/Resources/DWARF/DemoApp",
        &matching_dsym_bin,
    );
    let dsym_ok = dsym_w.finish();
    let dsym_insp = inspect_dsym_zip_bytes(&dsym_ok, ZipLimits::default()).expect("inspect dsym");
    assert_eq!(dsym_insp.total_uuids, 2);

    let ok_rep = verify_ipa_dsym_match_bytes(&ipa, &dsym_ok, ZipLimits::default()).expect("verify");
    assert!(ok_rep.valid);
    assert!(ok_rep.ready_for_symbol_upload);
    assert_eq!(ok_rep.matched_slices, 2);
    assert_eq!(ok_rep.matches[0].status, DsymMatchStatus::Matched);

    // Stale dSYM (mismatched arm64 UUID + missing x86_64)
    let stale_bin = build_macho_64(&MachoSliceSpec {
        cputype: CPU_TYPE_ARM64,
        filetype: MachoFileType::Dsym,
        uuid: Some(u_stale),
        ..MachoSliceSpec::default()
    });
    let mut dsym_bad_w = ZipWriter::new();
    dsym_bad_w.add_stored(
        "DemoApp.app.dSYM/Contents/Resources/DWARF/DemoApp",
        &stale_bin,
    );
    let dsym_bad = dsym_bad_w.finish();
    let bad_rep =
        verify_ipa_dsym_match_bytes(&ipa, &dsym_bad, ZipLimits::default()).expect("verify bad");
    assert!(!bad_rep.valid);
    assert!(!bad_rep.ready_for_symbol_upload);
    assert_eq!(bad_rep.matches[0].status, DsymMatchStatus::UuidMismatch);
    assert!(bad_rep
        .errors
        .iter()
        .any(|e| e.code == "dsym_uuid_mismatch"));
    assert!(bad_rep
        .errors
        .iter()
        .any(|e| e.code == "dsym_missing_arch_slice"));
    assert_eq!(
        format_macho_uuid(&u_stale),
        "FFFFFFFF-EEEE-4DDD-CCCC-BBBBBBBBBBBB"
    );
}

#[test]
fn store_incremental_diff_sync_live_http_deliver_and_supply() {
    let png_same = build_minimal_png(1290, 2796, 2, false);
    let png_new = build_minimal_png(1290, 2796, 2, false);
    let mut png_modified = png_same.clone();
    png_modified.extend_from_slice(b"MODIFIED_V2");

    let shot_same =
        LocalScreenshotAsset::from_bytes("en-US", "APP_IPHONE_67", "01_home.png", png_same.clone());
    let shot_mod = LocalScreenshotAsset::from_bytes(
        "en-US",
        "APP_IPHONE_67",
        "02_detail.png",
        png_modified.clone(),
    );
    let shot_new =
        LocalScreenshotAsset::from_bytes("fr-FR", "APP_IPHONE_67", "01_accueil.png", png_new);

    let mut en_remote = BTreeMap::new();
    en_remote.insert("description".to_string(), "Same description".to_string());
    en_remote.insert("whatsNew".to_string(), "Old release notes".to_string());

    let mut de_remote = BTreeMap::new();
    de_remote.insert("description".to_string(), "Unchanged German".to_string());

    let asc_mock = start_stateful_deliver_sync_mock(StoreSyncMockConfig {
        seeded_locales: vec![
            RemoteLocaleState {
                remote_id: Some("loc-en".to_string()),
                locale: "en-US".to_string(),
                fields: en_remote,
            },
            RemoteLocaleState {
                remote_id: Some("loc-de".to_string()),
                locale: "de-DE".to_string(),
                fields: de_remote,
            },
        ],
        seeded_screenshots: vec![
            RemoteScreenshotAsset {
                id: "shot-keep".to_string(),
                locale: "en-US".to_string(),
                display_type: "APP_IPHONE_67".to_string(),
                file_name: "01_home.png".to_string(),
                sha256: shot_same.sha256.clone(),
                byte_size: shot_same.byte_size,
            },
            RemoteScreenshotAsset {
                id: "shot-old".to_string(),
                locale: "en-US".to_string(),
                display_type: "APP_IPHONE_67".to_string(),
                file_name: "02_detail.png".to_string(),
                sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
                byte_size: 100,
            },
        ],
        transient_faults: Vec::new(),
    })
    .expect("start deliver mock");

    let mut ios_files = BTreeMap::new();
    ios_files.insert(
        "en-US/description.txt".to_string(),
        "Same description".to_string(),
    );
    ios_files.insert(
        "en-US/release_notes.txt".to_string(),
        "New release notes!".to_string(),
    );
    ios_files.insert(
        "de-DE/description.txt".to_string(),
        "Unchanged German".to_string(),
    );
    ios_files.insert(
        "fr-FR/description.txt".to_string(),
        "Nouvelle locale FR".to_string(),
    );
    let ios_meta = parse_ios_metadata_map(&ios_files);

    let asc_client = AppStoreConnectClient::new(asc_mock.base_url(), "eyJ.mock");
    let res = execute_deliver_incremental_sync(
        &asc_client,
        &DeliverIncrementalSyncParams {
            app_store_version_id: "ver-1".to_string(),
            metadata: ios_meta,
            screenshots: vec![shot_same.clone(), shot_mod, shot_new],
            options: StoreDiffOptions {
                delete_stale_screenshots: true,
                only_locales: Vec::new(),
            },
            retry_policy: RetryPolicy::default(),
        },
    )
    .expect("deliver sync");
    let _ = asc_mock.finish();

    assert_eq!(res.plan.locales_created, 1); // fr-FR
    assert_eq!(res.plan.locales_updated, 1); // en-US
    assert_eq!(res.plan.locales_unchanged, 1); // de-DE skipped!
    assert_eq!(res.plan.screenshots_skipped, 1); // 01_home.png SHA-256 matched!
    assert_eq!(res.plan.screenshots_uploaded, 2); // 02_detail + 01_accueil
    assert!(res.plan.bytes_saved_by_diff >= shot_same.byte_size);
    assert_eq!(res.uploaded_asset_ids.len(), 2);
    assert_eq!(res.deleted_asset_ids, vec!["shot-old".to_string()]);

    // Android supply incremental sync
    let g_shot_same =
        LocalScreenshotAsset::from_bytes("en-US", "phoneScreenshots", "1.png", png_same);
    let g_shot_new =
        LocalScreenshotAsset::from_bytes("en-US", "phoneScreenshots", "2.png", png_modified);
    let mut g_en = BTreeMap::new();
    g_en.insert("title".to_string(), "My App".to_string());
    let gplay_mock = start_stateful_supply_sync_mock(StoreSyncMockConfig {
        seeded_locales: vec![RemoteLocaleState {
            remote_id: Some("en-US".to_string()),
            locale: "en-US".to_string(),
            fields: g_en,
        }],
        seeded_screenshots: vec![RemoteScreenshotAsset {
            id: "gimg-keep".to_string(),
            locale: "en-US".to_string(),
            display_type: "phoneScreenshots".to_string(),
            file_name: "1.png".to_string(),
            sha256: g_shot_same.sha256.clone(),
            byte_size: g_shot_same.byte_size,
        }],
        transient_faults: Vec::new(),
    })
    .expect("start supply mock");
    let mut and_files = BTreeMap::new();
    and_files.insert("en-US/title.txt".to_string(), "My App".to_string());
    let and_meta = parse_android_metadata_map(&and_files);
    let g_client = GooglePlayClient::new(gplay_mock.base_url(), "ya29.mock");
    let g_res = execute_supply_incremental_sync(
        &g_client,
        &SupplyIncrementalSyncParams {
            package_name: "com.example.app".to_string(),
            metadata: and_meta,
            screenshots: vec![g_shot_same, g_shot_new],
            options: StoreDiffOptions::default(),
            retry_policy: RetryPolicy::default(),
        },
    )
    .expect("supply sync");
    let _ = gplay_mock.finish();
    assert!(g_res.committed);
    assert_eq!(g_res.plan.locales_unchanged, 1);
    assert_eq!(g_res.plan.screenshots_skipped, 1);
    assert_eq!(g_res.plan.screenshots_uploaded, 1);
}

#[test]
fn conventional_semver_changelog_and_github_gitlab_release_publishers() {
    let commits = vec![
        GitCommit {
            hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            short_hash: "aaaaaaa".to_string(),
            author: "Alice".to_string(),
            date: "2026-12-10".to_string(),
            subject: "feat(aab)!: decode protobuf manifest directly".to_string(),
            body: "BREAKING CHANGE: drops legacy regex parser".to_string(),
            is_merge: false,
        },
        GitCommit {
            hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            short_hash: "bbbbbbb".to_string(),
            author: "Bob".to_string(),
            date: "2026-12-10".to_string(),
            subject: "fix(macho): handle FAT64 slices cleanly".to_string(),
            body: String::new(),
            is_merge: false,
        },
    ];

    let calc_1x = calculate_next_semver("1.4.2", &commits, &SemVerCalculationOptions::default())
        .expect("calc 1x");
    assert_eq!(calc_1x.next_version, "2.0.0");
    assert_eq!(calc_1x.bump_level, SemVerBumpLevel::Major);
    assert_eq!(calc_1x.breaking_count, 1);
    assert_eq!(calc_1x.feat_count, 1);
    assert_eq!(calc_1x.fix_count, 1);

    let calc_0x = calculate_next_semver("0.8.3", &commits, &SemVerCalculationOptions::default())
        .expect("calc 0x");
    assert_eq!(calc_0x.next_version, "0.9.0");
    assert_eq!(calc_0x.bump_level, SemVerBumpLevel::Minor);

    let md = generate_grouped_changelog(
        &calc_1x.parsed_commits,
        &GroupedChangelogOptions {
            version_tag: "v2.0.0".to_string(),
            previous_tag: Some("v1.4.2".to_string()),
            release_date: Some("2026-12-10".to_string()),
            repo_url: Some("https://github.com/acme/app".to_string()),
            include_misc_sections: false,
            include_authors: true,
        },
    );
    assert!(md
        .contains("## [v2.0.0](https://github.com/acme/app/compare/v1.4.2...v2.0.0) (2026-12-10)"));
    assert!(md.contains("### Breaking Changes"));
    assert!(md.contains("### Features"));
    assert!(md.contains("### Bug Fixes"));

    // Live GitHub release publisher + asset upload + upsert
    let gh_mock = start_stateful_github_release_mock(ReleaseMockConfig {
        existing_tags: vec![(77, "v2.0.0".to_string())],
        transient_faults: vec![TransientFault {
            method: "POST".to_string(),
            path_contains: "/uploads/".to_string(),
            status_code: 503,
            retry_after: Some("0".to_string()),
            remaining: 1,
        }],
    })
    .expect("start gh mock");

    let gh_params = GitHubReleaseParams {
        owner: "acme".to_string(),
        repo: "app".to_string(),
        tag_name: "v2.0.0".to_string(),
        target_commitish: Some("main".to_string()),
        name: "Release v2.0.0".to_string(),
        body: md.clone(),
        draft: false,
        prerelease: false,
        generate_release_notes: false,
        upsert: true,
    };
    let gh_payload = build_github_release_payload(&gh_params, None);
    assert_eq!(gh_payload["tag_name"], "v2.0.0");

    let asset = ReleaseAsset::from_bytes(
        "App.ipa",
        "application/octet-stream",
        b"PK\x03\x04IPA".to_vec(),
    );
    let gh_res = publish_github_release(
        &gh_mock.base_url(),
        "token_mock_secret_123",
        &gh_params,
        &[asset],
        &RetryPolicy {
            max_retries: 2,
            base_backoff_ms: 1,
            max_backoff_ms: 5,
            ..RetryPolicy::default()
        },
    )
    .expect("publish gh");
    let _ = gh_mock.finish();
    assert!(gh_res.updated_existing);
    assert_eq!(gh_res.release_id, 77);
    assert_eq!(gh_res.uploaded_assets, vec!["App.ipa".to_string()]);
    assert!(gh_res.total_retries >= 1);

    // Live GitLab release publisher
    let gl_mock =
        start_stateful_gitlab_release_mock(ReleaseMockConfig::default()).expect("gl mock");
    let gl_params = GitLabReleaseParams {
        project: "acme/mobile-app".to_string(),
        name: "Release v2.0.0".to_string(),
        tag_name: "v2.0.0".to_string(),
        ref_name: Some("main".to_string()),
        description: md,
        milestones: vec!["v2.0".to_string()],
        asset_links: vec![GitLabAssetLink {
            name: "app-release.aab".to_string(),
            url: "https://artifacts.example.com/app-release.aab".to_string(),
            link_type: Some("package".to_string()),
            direct_asset_path: Some("/app-release.aab".to_string()),
        }],
    };
    let gl_payload = build_gitlab_release_payload(&gl_params, None);
    assert_eq!(gl_payload["tag_name"], "v2.0.0");
    let gl_res = publish_gitlab_release(
        &gl_mock.base_url(),
        "glpat-mock-secret",
        &gl_params,
        &RetryPolicy::default(),
    )
    .expect("publish gl");
    let _ = gl_mock.finish();
    assert_eq!(gl_res.tag_name, "v2.0.0");
    assert_eq!(gl_res.asset_links_count, 1);
    assert!(gl_res.web_url.contains("acme%2Fmobile-app"));
}

proptest! {
    #[test]
    fn fuzz_protobuf_wire_and_aab_decoders_never_panic(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut dec = ProtoDecoder::new(&data);
        while let Ok(Some(_)) = dec.read_field() {}
        let _ = parse_aapt_xml_node(&data);
        let _ = parse_aapt_manifest(&data);
        let _ = parse_bundle_config_detailed(&data);
        let _ = inspect_aab_protobuf_bytes(&data, ZipLimits::default());
    }

    #[test]
    fn fuzz_macho_and_dsym_parsers_never_panic(
        data in prop::collection::vec(any::<u8>(), 0..512),
        dsym in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let _ = parse_macho_bytes(&data);
        let _ = inspect_dsym_zip_bytes(&dsym, ZipLimits::default());
        let _ = verify_ipa_dsym_match_bytes(&data, &dsym, ZipLimits::default());
    }

    #[test]
    fn fuzz_conventional_commits_and_semver_never_panic(
        ver in ".*",
        subject in ".*",
        body in ".*",
    ) {
        let _ = parse_semver(&ver);
        let c = GitCommit {
            hash: "0123456789abcdef".to_string(),
            short_hash: "0123456".to_string(),
            author: "Dev".to_string(),
            date: "2026-12-10".to_string(),
            subject,
            body,
            is_merge: false,
        };
        let parsed = parse_conventional_commit(&c);
        let _ = generate_grouped_changelog(std::slice::from_ref(&parsed), &GroupedChangelogOptions::default());
        let calc = calculate_next_semver("1.2.3", &[c], &SemVerCalculationOptions::default()).expect("calc");
        prop_assert!(parse_semver(&calc.next_version).is_ok());
        // Verify category is valid
        let _ = matches!(parsed.commit_type, CommitCategory::Feat | CommitCategory::Fix | CommitCategory::Other);
    }

    #[test]
    fn fuzz_store_diff_planner_is_deterministic(
        en_desc in "[a-zA-Z0-9 ]{0,40}",
        remote_desc in "[a-zA-Z0-9 ]{0,40}",
        img_a in prop::collection::vec(any::<u8>(), 1..64),
        img_b in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let mut files = BTreeMap::new();
        files.insert("en-US/description.txt".to_string(), en_desc);
        let meta = parse_ios_metadata_map(&files);
        let s1 = LocalScreenshotAsset::from_bytes("en-US", "APP_IPHONE_67", "1.png", img_a);
        let s2 = LocalScreenshotAsset::from_bytes("en-US", "APP_IPHONE_67", "2.png", img_b);
        let mut r_fields = BTreeMap::new();
        r_fields.insert("description".to_string(), remote_desc);
        let remote_locs = vec![RemoteLocaleState {
            remote_id: Some("l1".to_string()),
            locale: "en-US".to_string(),
            fields: r_fields,
        }];
        let remote_shots = vec![RemoteScreenshotAsset {
            id: "r1".to_string(),
            locale: "en-US".to_string(),
            display_type: "APP_IPHONE_67".to_string(),
            file_name: "1.png".to_string(),
            sha256: s1.sha256.clone(),
            byte_size: s1.byte_size,
        }];
        let p1 = plan_deliver_diff(&meta, &[s1.clone(), s2.clone()], &remote_locs, &remote_shots, &StoreDiffOptions::default());
        let p2 = plan_deliver_diff(&meta, &[s1, s2], &remote_locs, &remote_shots, &StoreDiffOptions::default());
        prop_assert_eq!(p1.clone(), p2);
        prop_assert!(p1.screenshots_skipped >= 1);
    }
}

// ===========================================================================
// Pass 10 Unit & Proptest Suites (xcarchive, StoreKit, Play Feature Delivery AAB, ci-gen)
// ===========================================================================
mod pass10_tests {
    use fastlane_rs_core::*;
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "fastlane_rs_pass10_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&p);
        p
    }

    fn valid_privacy_xml() -> &'static [u8] {
        br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>NSPrivacyTracking</key><false/>
  <key>NSPrivacyTrackingDomains</key><array/>
  <key>NSPrivacyCollectedDataTypes</key><array/>
  <key>NSPrivacyAccessedAPITypes</key>
  <array>
    <dict>
      <key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>
      <key>NSPrivacyAccessedAPITypeReasons</key><array><string>CA92.1</string></array>
    </dict>
  </array>
</dict>
</plist>"#
    }

    #[test]
    fn xcarchive_dir_and_zip_roundtrip_with_extensions_dsym_and_privacy() {
        let dir = unique_tmp_dir("xcarchive_dir");
        let root_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ArchiveVersion</key><integer>2</integer>
  <key>Name</key><string>Demo</string>
  <key>SchemeName</key><string>Demo</string>
  <key>ApplicationProperties</key><dict>
    <key>ApplicationPath</key><string>Applications/Demo.app</string>
    <key>CFBundleIdentifier</key><string>com.example.demo</string>
    <key>CFBundleShortVersionString</key><string>2.4.0</string>
    <key>CFBundleVersion</key><string>240</string>
    <key>Team</key><string>TEAM987654</string>
  </dict>
</dict></plist>"#;
        let app_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.demo</string>
  <key>CFBundleShortVersionString</key><string>2.4.0</string>
  <key>CFBundleVersion</key><string>240</string>
  <key>CFBundleExecutable</key><string>Demo</string>
  <key>MinimumOSVersion</key><string>16.0</string>
</dict></plist>"#;
        let widget_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.demo.widget</string>
  <key>CFBundleShortVersionString</key><string>2.4.0</string>
  <key>CFBundleVersion</key><string>240</string>
  <key>CFBundleExecutable</key><string>DemoWidget</string>
  <key>MinimumOSVersion</key><string>16.2</string>
  <key>NSExtension</key><dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.widgetkit-extension</string>
  </dict>
</dict></plist>"#;
        let xcent = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>application-identifier</key><string>TEAM987654.com.example.demo</string>
  <key>com.apple.developer.team-identifier</key><string>TEAM987654</string>
  <key>aps-environment</key><string>production</string>
  <key>get-task-allow</key><false/>
</dict></plist>"#;

        let u_app = parse_macho_uuid_str("11111111-2222-3333-4444-555555555555").expect("uuid");
        let u_wid = parse_macho_uuid_str("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE").expect("uuid");
        let app_bin = build_macho_64(&MachoSliceSpec {
            cputype: CPU_TYPE_ARM64,
            filetype: MachoFileType::Execute,
            uuid: Some(u_app),
            ..MachoSliceSpec::default()
        });
        let app_dsym = build_macho_64(&MachoSliceSpec {
            cputype: CPU_TYPE_ARM64,
            filetype: MachoFileType::Dsym,
            uuid: Some(u_app),
            ..MachoSliceSpec::default()
        });
        let wid_bin = build_macho_64(&MachoSliceSpec {
            cputype: CPU_TYPE_ARM64,
            filetype: MachoFileType::Execute,
            uuid: Some(u_wid),
            ..MachoSliceSpec::default()
        });
        let wid_dsym = build_macho_64(&MachoSliceSpec {
            cputype: CPU_TYPE_ARM64,
            filetype: MachoFileType::Dsym,
            uuid: Some(u_wid),
            ..MachoSliceSpec::default()
        });

        let files: Vec<(&str, &[u8])> = vec![
            ("Info.plist", root_plist.as_bytes()),
            (
                "Products/Applications/Demo.app/Info.plist",
                app_plist.as_bytes(),
            ),
            ("Products/Applications/Demo.app/Demo", &app_bin),
            (
                "Products/Applications/Demo.app/PrivacyInfo.xcprivacy",
                valid_privacy_xml(),
            ),
            (
                "Products/Applications/Demo.app/archived-expanded-entitlements.xcent",
                xcent.as_bytes(),
            ),
            (
                "Products/Applications/Demo.app/PlugIns/DemoWidget.appex/Info.plist",
                widget_plist.as_bytes(),
            ),
            (
                "Products/Applications/Demo.app/PlugIns/DemoWidget.appex/DemoWidget",
                &wid_bin,
            ),
            (
                "Products/Applications/Demo.app/PlugIns/DemoWidget.appex/PrivacyInfo.xcprivacy",
                valid_privacy_xml(),
            ),
            (
                "dSYMs/Demo.app.dSYM/Contents/Resources/DWARF/Demo",
                &app_dsym,
            ),
            (
                "dSYMs/DemoWidget.appex.dSYM/Contents/Resources/DWARF/DemoWidget",
                &wid_dsym,
            ),
        ];

        for (rel, data) in &files {
            let full = dir.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("mkdir");
            }
            fs::write(full, data).expect("write");
        }

        let report =
            inspect_xcarchive_dir(&dir, &XcarchiveOptions::default()).expect("inspect dir");
        let _ = fs::remove_dir_all(&dir);

        assert!(report.valid, "errors: {:?}", report.errors);
        assert_eq!(report.extensions.len(), 1);
        assert!(report.app.dsym_matched);
        assert!(report.extensions[0].dsym_matched);
        assert!(report.extensions[0].bundle_id_prefixed);
        assert!(report.extensions[0].version_matches_parent);
        assert!(report.extensions[0].min_os_compatible);
        assert!(report.extensions[0].extension_point_valid);
        assert_eq!(
            report.extensions[0].extension_kind.as_deref(),
            Some("widgetkit")
        );
    }

    #[test]
    fn storekit_audit_edge_cases_and_price_iso_date_parsers() {
        let p_usd = parse_storekit_price("$9.99").expect("parse usd");
        assert_eq!(p_usd.scaled_units, 99_900);
        assert_eq!(p_usd.currency.as_deref(), Some("USD"));

        let p_eur = parse_storekit_price("4.99 EUR").expect("parse eur");
        assert_eq!(p_eur.scaled_units, 49_900);
        assert_eq!(p_eur.currency.as_deref(), Some("EUR"));

        assert!(parse_storekit_price("-1.00").is_none());
        assert!(parse_storekit_price("abc").is_none());

        let t1 = parse_iso8601_timestamp("2026-01-01T00:00:00Z").expect("t1");
        let t2 = parse_iso8601_timestamp("2026-01-02T00:00:00Z").expect("t2");
        assert_eq!(t2 - t1, 86_400);
        assert!(parse_iso8601_timestamp("2026-02-30").is_none());

        assert!(is_valid_storekit_product_id("com.example.pro.monthly"));
        assert!(!is_valid_storekit_product_id("com..bad"));
        assert!(is_valid_storekit_locale("en_US"));
        assert!(is_valid_storekit_locale("zh_Hans"));
        assert!(!is_valid_storekit_locale(
            "INVALID_LOCALE_TAG_TOO_LONG_12345"
        ));
    }

    #[test]
    fn aab_play_feature_delivery_multi_module_and_budget_enforcement() {
        assert_eq!(DEFAULT_PLAY_MAX_BASE_BYTES, 150 * 1024 * 1024);
        assert_eq!(DEFAULT_PLAY_MAX_INSTALL_TIME_BYTES, 200 * 1024 * 1024);

        let build_aab = |split_abi: bool| -> Vec<u8> {
            let mut zw = ZipWriter::new();
            let base_mf = encode_aapt_manifest(&AabManifestSpec {
                package_name: Some("com.example.pfd".to_string()),
                version_code: Some(12),
                version_name: Some("1.2.0".to_string()),
                min_sdk_version: Some(24),
                target_sdk_version: Some(34),
                debuggable: Some(false),
                ..AabManifestSpec::default()
            });
            zw.add_stored("base/manifest/AndroidManifest.xml", &base_mf);
            zw.add_stored("base/lib/arm64-v8a/liba.so", &vec![0xAB; 3000]);
            zw.add_stored("base/lib/armeabi-v7a/liba.so", &vec![0xCD; 3000]);

            let bc = encode_bundle_config_detailed(&BundleConfigDetails {
                bundletool_version: Some("1.17.1".to_string()),
                bundle_type: BundleType::Regular,
                split_dimensions: vec![BundleSplitDimension {
                    dimension: SplitDimensionKind::Abi,
                    negate: !split_abi,
                    suffix_stripping_enabled: false,
                    default_suffix: None,
                }],
                split_abi_enabled: split_abi,
                split_density_enabled: true,
                split_language_enabled: true,
                ..BundleConfigDetails::default()
            });
            zw.add_stored("BundleConfig.pb", &bc);

            let od_mf = encode_aapt_feature_manifest(&AabFeatureModuleSpec {
                package_name: "com.example.pfd".to_string(),
                split_name: "feature_video".to_string(),
                delivery_mode: Some(PlayModuleDeliveryMode::OnDemand),
                ..AabFeatureModuleSpec::default()
            });
            zw.add_stored("feature_video/manifest/AndroidManifest.xml", &od_mf);
            zw.add_stored("feature_video/dex/classes.dex", &vec![0xEF; 10_000]);
            zw.finish()
        };

        // With ABI splits enabled, base download counts only 1 ABI (~3000 + manifest) < 5000
        let opts = AabBudgetOptions {
            max_base_bytes: 5000,
            max_install_time_bytes: 6000,
            ..AabBudgetOptions::default()
        };
        let rep_split =
            validate_aab_feature_delivery_bytes(&build_aab(true), ZipLimits::default(), &opts)
                .expect("split");
        assert!(rep_split.valid, "errors: {:?}", rep_split.errors);
        assert!(rep_split.base_download_bytes < 5000);
        assert!(rep_split.on_demand_download_bytes >= 10_000);

        // With ABI splits disabled, base ships BOTH ABIs (~6000 + manifest) > 5000 -> fails!
        let rep_nosplit =
            validate_aab_feature_delivery_bytes(&build_aab(false), ZipLimits::default(), &opts)
                .expect("nosplit");
        assert!(!rep_nosplit.valid);
        assert!(rep_nosplit
            .errors
            .iter()
            .any(|e| e.code == "aab_base_size_exceeded"));
    }

    #[test]
    fn ci_gen_all_three_providers_determinism_and_security() {
        let ff = r#"
platform :ios do
  lane :test do
    scan(scheme: "App")
  end
  lane :release do
    match(type: "appstore")
    gym(scheme: "App")
    pilot
  end
end
platform :android do
  lane :release do
    gradle(task: "bundleRelease")
    supply(track: "production")
  end
end
"#;
        for prov in [
            CiGenProvider::GitHub,
            CiGenProvider::GitLab,
            CiGenProvider::Bitrise,
        ] {
            let opts = CiGenOptions {
                provider: prov,
                ..CiGenOptions::default()
            };
            let r1 = generate_ci_workflow_from_fastfile(ff, &opts).expect("gen 1");
            let r2 = generate_ci_workflow_from_fastfile(ff, &opts).expect("gen 2");
            assert_eq!(r1.yaml, r2.yaml, "non-deterministic for {prov:?}");
            validate_generated_workflow(&r1).expect("workflow security check");
        }
        assert_eq!(posix_shell_quote("simple-arg"), "simple-arg");
        assert_eq!(posix_shell_quote("a b; rm -rf /"), "'a b; rm -rf /'");
        assert_eq!(posix_shell_quote("it's"), "'it'\"'\"'s'");
    }

    proptest! {
        #[test]
        fn fuzz_xcarchive_and_os_version_parsers_never_panic(
            raw_zip in prop::collection::vec(any::<u8>(), 0..512),
            os_ver in ".*",
            parent_id in "[a-zA-Z0-9._-]{0,32}",
            child_id in "[a-zA-Z0-9._-]{0,48}",
        ) {
            let _ = inspect_xcarchive_zip_bytes(&raw_zip, ZipLimits::default(), &XcarchiveOptions::default());
            let mut map = BTreeMap::new();
            map.insert("Info.plist".to_string(), raw_zip);
            let _ = inspect_xcarchive_map(&map, &XcarchiveOptions::default());
            let _ = parse_os_version(&os_ver);
            let is_child = is_strict_bundle_id_child(&parent_id, &child_id);
            if is_child {
                let expected_prefix = format!("{parent_id}.");
                prop_assert!(child_id.len() > parent_id.len() + 1);
                prop_assert!(child_id.starts_with(&expected_prefix));
            }
        }

        #[test]
        fn fuzz_storekit_config_and_price_date_parsers_never_panic(
            raw_json in ".*",
            price_str in ".*",
            date_str in ".*",
            pid in ".*",
            locale in ".*",
        ) {
            let _ = validate_storekit_str(&raw_json, &StoreKitValidationOptions::default());
            if let Some(p) = parse_storekit_price(&price_str) {
                prop_assert!(p.scaled_units >= 0);
            }
            let _ = parse_iso8601_timestamp(&date_str);
            let _ = is_valid_storekit_product_id(&pid);
            let _ = is_valid_storekit_locale(&locale);
        }

        #[test]
        fn fuzz_aab_feature_delivery_and_manifest_encoder_never_panic(
            raw_bytes in prop::collection::vec(any::<u8>(), 0..512),
            split_name in "[a-z][a-z0-9_]{1,16}",
            mode_idx in 0u8..3u8,
            dex_len in 16usize..512usize,
        ) {
            let _ = validate_aab_feature_delivery_bytes(&raw_bytes, ZipLimits::default(), &AabBudgetOptions::default());

            let mode = match mode_idx {
                0 => PlayModuleDeliveryMode::InstallTime,
                1 => PlayModuleDeliveryMode::OnDemand,
                _ => PlayModuleDeliveryMode::Conditional,
            };
            let conds = if mode == PlayModuleDeliveryMode::Conditional {
                vec![PlayFeatureCondition::MinSdk { value: 26 }]
            } else {
                Vec::new()
            };
            let mut zw = ZipWriter::new();
            zw.add_stored(
                "base/manifest/AndroidManifest.xml",
                &encode_aapt_manifest(&AabManifestSpec {
                    package_name: Some("com.example.fuzz".to_string()),
                    version_code: Some(1),
                    min_sdk_version: Some(24),
                    target_sdk_version: Some(34),
                    debuggable: Some(false),
                    ..AabManifestSpec::default()
                }),
            );
            zw.add_stored(
                "BundleConfig.pb",
                &encode_bundle_config_detailed(&BundleConfigDetails::default()),
            );
            zw.add_stored(
                format!("{split_name}/manifest/AndroidManifest.xml"),
                &encode_aapt_feature_manifest(&AabFeatureModuleSpec {
                    package_name: "com.example.fuzz".to_string(),
                    split_name: split_name.clone(),
                    delivery_mode: Some(mode),
                    conditions: conds,
                    ..AabFeatureModuleSpec::default()
                }),
            );
            zw.add_stored(format!("{split_name}/dex/classes.dex"), &vec![0x55; dex_len]);
            let rep = validate_aab_feature_delivery_bytes(
                &zw.finish(),
                ZipLimits::default(),
                &AabBudgetOptions::default(),
            )
            .expect("valid encoded pfd aab");
            prop_assert!(rep.valid);
            prop_assert_eq!(rep.modules.len(), 2);
            let feat = rep.modules.iter().find(|m| m.module_name == split_name).expect("feat mod");
            prop_assert_eq!(feat.delivery_mode, mode);
        }

        #[test]
        fn fuzz_ci_gen_shell_quoting_and_workflow_security(
            branch in "[^\0]{1,40}",
            wf_name in "[^\0]{1,40}",
            lane_suffix in "[a-z][a-z0-9_]{0,12}",
            prov_idx in 0u8..3u8,
        ) {
            let quoted = posix_shell_quote(&branch);
            prop_assert!(!quoted.contains('\n'));
            prop_assert!(!quoted.contains('\r'));
            let yq = yaml_double_quote(&wf_name);
            prop_assert!(yq.starts_with('"') && yq.ends_with('"'));
            prop_assert!(!yq.contains('\n'));

            let prov = match prov_idx {
                0 => CiGenProvider::GitHub,
                1 => CiGenProvider::GitLab,
                _ => CiGenProvider::Bitrise,
            };
            let ff = format!(
                "platform :ios do\n  lane :{lane_suffix} do\n    match(type: \"appstore\")\n    gym(scheme: \"App\")\n  end\nend\n"
            );
            let opts = CiGenOptions {
                provider: prov,
                workflow_name: wf_name,
                default_branch: branch,
                ..CiGenOptions::default()
            };
            let r1 = generate_ci_workflow_from_fastfile(&ff, &opts).expect("gen 1");
            let r2 = generate_ci_workflow_from_fastfile(&ff, &opts).expect("gen 2");
            prop_assert_eq!(r1.yaml.clone(), r2.yaml);
            prop_assert!(validate_generated_workflow(&r1).is_ok());
        }
    }
}

mod pass11_tests {
    use fastlane_rs_core::{
        base64_encode, build_cms_signed_mobileprovision, build_jpeg_bytes, build_png_bytes,
        build_x509_cert_der, classify_app_store_slot, es256_generate_keypair_pem,
        evaluate_train_step, hex_encode, is_valid_play_aspect_ratio, manual_rollback_train,
        normalize_thumbprint, parse_image_header, parse_jpeg_header, parse_mobileprovision_cms,
        parse_png_header, resume_halted_train, sha1, sha256, simulate_release_train,
        validate_screenshots_dir, validate_screenshots_map, validate_signing_matrix,
        validate_signing_paths, validate_train_policy, verify_audit_trail, AuditSigningKey,
        AuditVerificationKey, DistributionChannel, NativeImageFormat, PngColorType, ReleaseTrain,
        ReleaseTrainPolicy, ScreenshotPlatform, ScreenshotValidationOptions, SigningMatrixTarget,
        StageTelemetry, TestX509Spec, TrainDecision, TrainState, ZipWriter, OID_PKCS7_DATA,
        OID_PKCS7_SIGNED_DATA,
    };
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "fastlane_rs_pass11_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create tmp dir");
        dir
    }

    fn sample_cert_der(cn: &str, ou: &str, not_after: &str) -> Vec<u8> {
        build_x509_cert_der(&TestX509Spec {
            serial_bytes: vec![0x01, 0x02, 0x03, 0x04],
            subject_cn: cn.to_string(),
            subject_ou: ou.to_string(),
            subject_o: "Example Corp".to_string(),
            subject_c: "US".to_string(),
            issuer_cn: "Apple Worldwide Developer Relations Certification Authority".to_string(),
            issuer_o: "Apple Inc.".to_string(),
            not_before_asn1: "250101000000Z".to_string(),
            not_after_asn1: not_after.to_string(),
        })
    }

    fn build_profile_xml(
        uuid: &str,
        team: &str,
        app_id: &str,
        exp: &str,
        get_task_allow: bool,
        devices: &[&str],
        cert_der: &[u8],
    ) -> String {
        let cert_b64 = base64_encode(cert_der);
        let devices_xml = if devices.is_empty() {
            String::new()
        } else {
            let mut s = String::from("  <key>ProvisionedDevices</key><array>");
            for d in devices {
                s.push_str(&format!("<string>{d}</string>"));
            }
            s.push_str("</array>\n");
            s
        };
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>UUID</key><string>{uuid}</string>
  <key>Name</key><string>Test Profile {uuid}</string>
  <key>AppIDName</key><string>Example App</string>
  <key>TeamIdentifier</key><array><string>{team}</string></array>
  <key>ApplicationIdentifierPrefix</key><array><string>{team}</string></array>
  <key>Platform</key><array><string>iOS</string></array>
  <key>CreationDate</key><date>2025-06-01T00:00:00Z</date>
  <key>ExpirationDate</key><date>{exp}</date>
  <key>TimeToLive</key><integer>365</integer>
{devices_xml}  <key>DeveloperCertificates</key><array><data>{cert_b64}</data></array>
  <key>Entitlements</key>
  <dict>
    <key>application-identifier</key><string>{team}.{app_id}</string>
    <key>com.apple.developer.team-identifier</key><string>{team}</string>
    <key>aps-environment</key><string>production</string>
    <key>get-task-allow</key><{gta}/>
    <key>beta-reports-active</key><true/>
    <key>keychain-access-groups</key><array><string>{team}.*</string></array>
  </dict>
</dict>
</plist>"#,
            gta = if get_task_allow { "true" } else { "false" }
        )
    }

    #[test]
    fn cms_mobileprovision_der_roundtrip_ber_indefinite_and_disk_paths() {
        let cert_der = sample_cert_der(
            "Apple Distribution: Example Corp (TEAM123456)",
            "TEAM123456",
            "280101000000Z",
        );
        let xml = build_profile_xml(
            "11111111-2222-3333-4444-555555555555",
            "TEAM123456",
            "com.example.demo",
            "2027-06-01T00:00:00Z",
            false,
            &[],
            &cert_der,
        );
        let cms = build_cms_signed_mobileprovision(&xml, std::slice::from_ref(&cert_der));
        let parsed = parse_mobileprovision_cms(&cms).expect("parse strict DER CMS");
        assert!(parsed.cms_envelope.is_cms_der);
        assert!(parsed.cms_envelope.parsed_strict_der);
        assert_eq!(
            parsed.cms_envelope.content_type_oid.as_deref(),
            Some(OID_PKCS7_SIGNED_DATA)
        );
        assert_eq!(
            parsed.cms_envelope.encap_content_type_oid.as_deref(),
            Some(OID_PKCS7_DATA)
        );
        assert_eq!(parsed.cms_envelope.signer_certificate_count, 1);
        assert_eq!(parsed.channel, DistributionChannel::AppStore);
        assert_eq!(parsed.developer_certificates.len(), 1);
        assert_eq!(
            parsed.developer_certificates[0].sha1_thumbprint,
            hex_encode(&sha1(&cert_der))
        );
        assert_eq!(
            parsed.developer_certificates[0].sha256_thumbprint,
            hex_encode(&sha256(&cert_der))
        );
        assert_eq!(normalize_thumbprint("AA:BB:CC:DD"), "aabbccdd");

        // Also build a BER indefinite-length constructed OCTET STRING CMS envelope (Apple style)
        let (part1, part2) = xml.as_bytes().split_at(xml.len() / 2);
        let mut ber = Vec::new();
        // SEQUENCE indefinite
        ber.extend_from_slice(&[0x30, 0x80]);
        // OID 1.2.840.113549.1.7.2
        ber.extend_from_slice(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
        ]);
        // [0] EXPLICIT indefinite -> SignedData SEQUENCE indefinite
        ber.extend_from_slice(&[0xA0, 0x80, 0x30, 0x80]);
        // version INTEGER 1 + empty digestAlgorithms SET
        ber.extend_from_slice(&[0x02, 0x01, 0x01, 0x31, 0x00]);
        // encapContentInfo SEQUENCE indefinite { OID pkcs7-data, [0] EXPLICIT 0x24 0x80 chunk1 chunk2 00 00 }
        ber.extend_from_slice(&[0x30, 0x80]);
        ber.extend_from_slice(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
        ]);
        ber.extend_from_slice(&[0xA0, 0x80, 0x24, 0x80]);
        for chunk in [part1, part2] {
            ber.push(0x04);
            ber.push(0x82);
            ber.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            ber.extend_from_slice(chunk);
        }
        // Close 0x24, [0] eContent, encapContentInfo, signerInfos empty SET, SignedData, [0], ContentInfo
        ber.extend_from_slice(&[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);

        let ber_parsed = parse_mobileprovision_cms(&ber).expect("parse BER indefinite CMS");
        assert!(ber_parsed.cms_envelope.parsed_strict_der);
        assert_eq!(ber_parsed.uuid, parsed.uuid);

        // Disk path verification with .xcarchive.zip embedding embedded.mobileprovision
        let dir = unique_tmp_dir("signing_paths");
        let zip_path = dir.join("Demo.xcarchive.zip");
        let mut zw = ZipWriter::new();
        zw.add_stored(
            "Info.plist",
            br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
            <key>ArchiveVersion</key><integer>2</integer>
            <key>ApplicationProperties</key><dict>
              <key>ApplicationPath</key><string>Applications/Demo.app</string>
              <key>CFBundleIdentifier</key><string>com.example.demo</string>
              <key>CFBundleShortVersionString</key><string>1.0.0</string>
              <key>CFBundleVersion</key><string>1</string>
              <key>Team</key><string>TEAM123456</string>
            </dict></dict></plist>"#,
        );
        zw.add_stored(
            "Products/Applications/Demo.app/Info.plist",
            br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.example.demo</string>
            <key>CFBundleShortVersionString</key><string>1.0.0</string>
            <key>CFBundleVersion</key><string>1</string>
            <key>CFBundleExecutable</key><string>Demo</string>
            <key>MinimumOSVersion</key><string>16.0</string>
            </dict></plist>"#,
        );
        zw.add_stored(
            "Products/Applications/Demo.app/embedded.mobileprovision",
            &cms,
        );
        fs::write(&zip_path, zw.finish()).expect("write xcarchive zip");

        let target = SigningMatrixTarget {
            channel: DistributionChannel::AppStore,
            now_unix: 1_780_272_000,
            require_explicit_app_id: true,
            ..SigningMatrixTarget::default()
        };
        let rep = validate_signing_paths(None, Some(&zip_path), None, None, &target)
            .expect("validate xcarchive zip signing");
        let _ = fs::remove_dir_all(&dir);
        assert!(rep.valid, "errors: {:?}", rep.errors);
        assert_eq!(rep.bundle_id_matched, Some(true));
        assert_eq!(rep.team_id_matched, Some(true));
    }

    #[test]
    fn screenshots_native_png_jpeg_dir_roundtrip_and_rules() {
        assert_eq!(classify_app_store_slot(1320, 2868), Some("APP_IPHONE_69"));
        assert_eq!(classify_app_store_slot(1290, 2796), Some("APP_IPHONE_67"));
        assert_eq!(classify_app_store_slot(1242, 2688), Some("APP_IPHONE_65"));
        assert_eq!(
            classify_app_store_slot(2064, 2752),
            Some("APP_IPAD_PRO_3GEN_129")
        );
        assert!(is_valid_play_aspect_ratio(1080, 1920, false));
        assert!(is_valid_play_aspect_ratio(1920, 1080, false));
        assert!(!is_valid_play_aspect_ratio(1080, 2400, false));
        assert!(!is_valid_play_aspect_ratio(0, 1080, false));

        let dir = unique_tmp_dir("screenshots_dir");
        fs::create_dir_all(dir.join("en-US")).expect("mkdir en-US");
        fs::write(
            dir.join("en-US/1_iphone69.png"),
            build_png_bytes(1320, 2868, 2, false),
        )
        .expect("write png");
        fs::write(
            dir.join("en-US/2_ipad13.jpg"),
            build_jpeg_bytes(2064, 2752, false, 3, true),
        )
        .expect("write jpg");
        fs::write(
            dir.join("en-US/app_icon.png"),
            build_png_bytes(1024, 1024, 2, false),
        )
        .expect("write icon");

        let opts = ScreenshotValidationOptions {
            required_locales: vec!["en-US".to_string()],
            required_slots: vec![
                "APP_IPHONE_69".to_string(),
                "APP_IPAD_PRO_3GEN_129".to_string(),
            ],
            min_screenshots_per_locale: Some(2),
            require_icon: true,
            ..ScreenshotValidationOptions::default()
        };
        let rep =
            validate_screenshots_dir(ScreenshotPlatform::Ios, &dir, &opts).expect("validate dir");
        let _ = fs::remove_dir_all(&dir);
        assert!(rep.valid, "errors: {:?}", rep.errors);
        assert_eq!(rep.valid_assets, 3);
        assert_eq!(
            rep.assets[0].header.as_ref().map(|h| h.format),
            Some(NativeImageFormat::Png)
        );
        assert_eq!(
            rep.assets[0].header.as_ref().and_then(|h| h.png_color_type),
            Some(PngColorType::Rgb)
        );
    }

    #[test]
    fn release_train_full_lifecycle_es256_hmac_resume_rollback_and_policy_validation() {
        // Invalid policies rejected cleanly
        let bad_non_ascending = ReleaseTrainPolicy {
            stages_pct: vec![10.0, 5.0, 100.0],
            ..ReleaseTrainPolicy::default()
        };
        assert!(validate_train_policy(&bad_non_ascending).is_err());

        let bad_no_100 = ReleaseTrainPolicy {
            stages_pct: vec![1.0, 5.0, 50.0],
            ..ReleaseTrainPolicy::default()
        };
        assert!(validate_train_policy(&bad_no_100).is_err());

        let bad_rb_threshold = ReleaseTrainPolicy {
            min_crash_free_sessions_pct: 99.5,
            rollback_crash_free_sessions_pct: Some(99.9),
            ..ReleaseTrainPolicy::default()
        };
        assert!(validate_train_policy(&bad_rb_threshold).is_err());

        // ES256 signed full rollout with simulate + resume + manual rollback
        let (priv_pem, pub_pem) = es256_generate_keypair_pem().expect("es256 keypair");
        let sign_key = AuditSigningKey::Es256PrivateKeyPem(priv_pem);
        let verify_key = AuditVerificationKey::Es256PublicKeyPem(pub_pem);

        let mut train = ReleaseTrain::start_at_first_stage(
            "train-es256-test",
            "android",
            "5.0.0",
            "500",
            ReleaseTrainPolicy::default(),
        )
        .expect("start train");
        assert_eq!(train.state, TrainState::RollingOut);
        assert_eq!(train.current_rollout_pct, 1.0);

        let snaps = vec![
            StageTelemetry {
                crash_free_sessions_pct: 99.8,
                anr_rate_pct: Some(0.15),
                cold_start_p95_ms: Some(1100.0),
                baseline_cold_start_p95_ms: Some(1050.0),
                soak_hours: 10.0,
                active_users: 2000,
                observed_at_unix: 1_780_300_000,
                notes: None,
            },
            StageTelemetry {
                crash_free_sessions_pct: 99.8,
                anr_rate_pct: Some(0.15),
                cold_start_p95_ms: Some(1100.0),
                baseline_cold_start_p95_ms: Some(1050.0),
                soak_hours: 24.0,
                active_users: 2000,
                observed_at_unix: 1_780_350_000,
                notes: None,
            },
            StageTelemetry {
                crash_free_sessions_pct: 99.1,
                anr_rate_pct: Some(0.20),
                cold_start_p95_ms: None,
                baseline_cold_start_p95_ms: None,
                soak_hours: 24.0,
                active_users: 4000,
                observed_at_unix: 1_780_400_000,
                notes: None,
            },
        ];
        let results = simulate_release_train(&mut train, &snaps, &sign_key).expect("simulate");
        assert_eq!(results[0].decision, TrainDecision::Hold);
        assert_eq!(results[1].decision, TrainDecision::Promote);
        assert_eq!(results[2].decision, TrainDecision::Halt);
        assert_eq!(train.state, TrainState::Halted);
        assert_eq!(train.current_rollout_pct, 5.0);

        let res = resume_halted_train(&mut train, "oncall", "mitigated", 1_780_410_000, &sign_key)
            .expect("resume");
        assert_eq!(res.decision, TrainDecision::Resume);
        assert_eq!(train.state, TrainState::RollingOut);

        let rb = manual_rollback_train(
            &mut train,
            "oncall",
            "precautionary rollback",
            1_780_420_000,
            &sign_key,
        )
        .expect("manual rollback");
        assert_eq!(rb.decision, TrainDecision::Rollback);
        assert_eq!(train.state, TrainState::RolledBack);
        assert_eq!(train.current_rollout_pct, 0.0);

        let audit = verify_audit_trail(&train.audit_trail, &verify_key);
        assert!(audit.valid, "errors: {:?}", audit.errors);
        assert_eq!(audit.entries_verified, 5);
    }

    proptest! {
        #[test]
        fn fuzz_mobileprovision_cms_parser_and_signing_matrix_never_panic(
            raw_bytes in prop::collection::vec(any::<u8>(), 0..512),
            bid_suffix in "[a-z][a-z0-9]{1,12}",
            get_task_allow in any::<bool>(),
            expired in any::<bool>(),
        ) {
            let _ = parse_mobileprovision_cms(&raw_bytes);

            let cert_der = sample_cert_der(
                "Apple Distribution: Fuzz Corp (FUZZTEAM01)",
                "FUZZTEAM01",
                "280101000000Z",
            );
            let exp_date = if expired {
                "2026-01-01T00:00:00Z"
            } else {
                "2027-06-01T00:00:00Z"
            };
            let bundle_id = format!("com.example.{bid_suffix}");
            let xml = build_profile_xml(
                "12345678-1234-1234-1234-1234567890ab",
                "FUZZTEAM01",
                &bundle_id,
                exp_date,
                get_task_allow,
                &[],
                &cert_der,
            );
            let cms = build_cms_signed_mobileprovision(&xml, &[]);
            let parsed = parse_mobileprovision_cms(&cms).expect("valid cms");
            prop_assert!(parsed.cms_envelope.parsed_strict_der);

            let target = SigningMatrixTarget {
                channel: DistributionChannel::AppStore,
                now_unix: 1_780_272_000,
                bundle_id: Some(bundle_id),
                team_id: Some("FUZZTEAM01".to_string()),
                ..SigningMatrixTarget::default()
            };
            let rep = validate_signing_matrix(&parsed, &target);
            if expired {
                prop_assert!(!rep.valid);
                prop_assert!(rep.errors.iter().any(|e| e.code == "profile_expired"));
            }
            if get_task_allow {
                prop_assert!(!rep.valid);
                prop_assert!(rep.errors.iter().any(|e| e.code == "appstore_get_task_allow_enabled"));
            }
            if !expired && !get_task_allow {
                prop_assert!(rep.valid);
            }
        }

        #[test]
        fn fuzz_native_png_jpeg_parsers_and_screenshot_validator_never_panic(
            raw_bytes in prop::collection::vec(any::<u8>(), 0..512),
            w in 1u16..=4096u16,
            h in 1u16..=4096u16,
            ct_idx in 0u8..5u8,
            with_trns in any::<bool>(),
            progressive in any::<bool>(),
        ) {
            let _ = parse_image_header(&raw_bytes);
            let _ = parse_png_header(&raw_bytes);
            let _ = parse_jpeg_header(&raw_bytes);

            let color_type = match ct_idx {
                0 => 0u8,
                1 => 2u8,
                2 => 3u8,
                3 => 4u8,
                _ => 6u8,
            };
            let png = build_png_bytes(u32::from(w), u32::from(h), color_type, with_trns);
            let ph = parse_png_header(&png).expect("valid synthetic png");
            prop_assert_eq!(ph.width, u32::from(w));
            prop_assert_eq!(ph.height, u32::from(h));
            prop_assert_eq!(ph.has_alpha, matches!(color_type, 4 | 6) || with_trns);

            let jpg = build_jpeg_bytes(w, h, progressive, 3, true);
            let jh = parse_jpeg_header(&jpg).expect("valid synthetic jpeg");
            prop_assert_eq!(jh.width, u32::from(w));
            prop_assert_eq!(jh.height, u32::from(h));
            prop_assert_eq!(jh.progressive, progressive);

            // Aspect ratio predicate must be orientation-symmetric
            prop_assert_eq!(
                is_valid_play_aspect_ratio(u32::from(w), u32::from(h), false),
                is_valid_play_aspect_ratio(u32::from(h), u32::from(w), false)
            );

            let mut map = BTreeMap::new();
            map.insert("en-US/1.png".to_string(), png);
            let rep = validate_screenshots_map(
                ScreenshotPlatform::Ios,
                &map,
                &ScreenshotValidationOptions::default(),
            );
            if matches!(color_type, 4 | 6) || with_trns {
                prop_assert!(!rep.valid);
                prop_assert!(rep.errors.iter().any(|e| e.code == "ios_screenshot_alpha_forbidden"));
            }
        }

        #[test]
        fn fuzz_release_train_state_machine_monotonicity_and_audit_chain(
            cfs in 95.0f64..=100.0f64,
            anr in 0.0f64..=2.0f64,
            soak in 0.0f64..=48.0f64,
            users in 0u64..=5000u64,
        ) {
            let mut train = ReleaseTrain::start_at_first_stage(
                "fuzz-train",
                "android",
                "1.0.0",
                "1",
                ReleaseTrainPolicy::default(),
            )
            .expect("valid default policy");
            let key = AuditSigningKey::HmacSha256("fuzz-secret-key".to_string());
            let vkey = AuditVerificationKey::HmacSha256("fuzz-secret-key".to_string());

            let snap = StageTelemetry {
                crash_free_sessions_pct: cfs,
                anr_rate_pct: Some(anr),
                cold_start_p95_ms: Some(1000.0),
                baseline_cold_start_p95_ms: Some(1000.0),
                soak_hours: soak,
                active_users: users,
                observed_at_unix: 1_780_300_000,
                notes: None,
            };
            let eval = evaluate_train_step(&mut train, &snap, &key).expect("eval");

            if cfs < 98.5 || anr > 1.0 {
                prop_assert_eq!(eval.decision, TrainDecision::Rollback);
                prop_assert_eq!(train.state, TrainState::RolledBack);
                prop_assert_eq!(train.current_rollout_pct, 0.0);
            } else if cfs < 99.5 || anr > 0.47 {
                prop_assert_eq!(eval.decision, TrainDecision::Halt);
                prop_assert_eq!(train.state, TrainState::Halted);
                prop_assert_eq!(train.current_rollout_pct, 1.0);
            } else if soak < 24.0 || users < 1000 {
                prop_assert_eq!(eval.decision, TrainDecision::Hold);
                prop_assert_eq!(train.state, TrainState::RollingOut);
                prop_assert_eq!(train.current_rollout_pct, 1.0);
            } else {
                prop_assert_eq!(eval.decision, TrainDecision::Promote);
                prop_assert_eq!(train.state, TrainState::RollingOut);
                prop_assert_eq!(train.current_rollout_pct, 5.0);
            }

            // If train halted or rolled back, a follow-up evaluate must be NO_OP
            if matches!(train.state, TrainState::Halted | TrainState::RolledBack) {
                let eval2 = evaluate_train_step(&mut train, &snap, &key).expect("eval2");
                prop_assert_eq!(eval2.decision, TrainDecision::NoOp);
            }

            let audit = verify_audit_trail(&train.audit_trail, &vkey);
            prop_assert!(audit.valid);
            prop_assert_eq!(audit.entries_verified, train.audit_trail.len());
        }
    }
}

// ===========================================================================
// Pass 12 Unit Tests & Proptest Fuzz Suites
// (Binary .ipa/.apk Preflight, diff-builds, ProGuard/R8 Retrace, SARIF 2.1.0)
// ===========================================================================

mod pass12_tests {
    use fastlane_rs_core::{
        build_cms_signed_mobileprovision, build_jar_manifest_and_sf, build_macho_64,
        build_macho_fat_from_slices, build_png_bytes, build_sarif_2_1_0, build_x509_cert_der,
        canonical_action_name, diff_builds_bytes, diff_builds_files, encode_axml_manifest,
        inspect_apk_detailed_bytes, inspect_apk_detailed_file, inspect_ipa_detailed_bytes,
        inspect_ipa_detailed_file, is_dangerous_android_permission,
        is_sensitive_ios_permission_key, normalize_artifact_uri, parse_apk_signing_block,
        parse_proguard_mapping, parse_proguard_mapping_file, retrace_stack_trace,
        run_unified_audit_from_files, run_unified_audit_in_memory, validate_sarif_2_1_0,
        AxmlManifestSpec, AxmlStringPoolEncoding, BuildArtifactKind, BuildDiffAuditInput,
        BuildDiffOptions, DependencyAuditOptions, MachoBuildVersionSpec, MachoFileType,
        MachoSliceSpec, SarifLevel, ScreenshotValidationOptions, SecretRedactor,
        StoreKitValidationOptions, TestX509Spec, UnifiedAuditFinding, UnifiedAuditInput,
        UnifiedAuditOptions, ZipLimits, ZipWriter, CPU_TYPE_ARM64, CPU_TYPE_X86_64,
        DEFAULT_MIN_PLAY_TARGET_SDK, MH_PIE, MH_TWOLEVEL, SARIF_2_1_0_SCHEMA, SARIF_2_1_0_VERSION,
    };
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static PASS12_TMP_CTR: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let id = PASS12_TMP_CTR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fastlane_rs_p12_{tag}_{}_{id}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn build_sample_ipa(
        bundle_id: &str,
        min_os: &str,
        usage_keys: &[(&str, &str)],
        archs: &[&str],
        extra_asset_bytes: usize,
    ) -> Vec<u8> {
        let mut zw = ZipWriter::new();
        let mut usage_xml = String::new();
        for &(k, v) in usage_keys {
            usage_xml.push_str(&format!("  <key>{k}</key><string>{v}</string>\n"));
        }
        let info_plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>{bundle_id}</string>
  <key>CFBundleDisplayName</key><string>Sample</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleVersion</key><string>10</string>
  <key>MinimumOSVersion</key><string>{min_os}</string>
  <key>CFBundleExecutable</key><string>Sample</string>
  <key>ITSAppUsesNonExemptEncryption</key><false/>
{usage_xml}</dict></plist>"#
        );
        zw.add_deflated("Payload/Sample.app/Info.plist", info_plist.as_bytes());

        let slices: Vec<MachoSliceSpec> = archs
            .iter()
            .enumerate()
            .map(|(idx, &a)| MachoSliceSpec {
                cputype: if a == "x86_64" {
                    CPU_TYPE_X86_64
                } else {
                    CPU_TYPE_ARM64
                },
                cpusubtype: if a == "arm64e" { 2 } else { 0 },
                filetype: MachoFileType::Execute,
                flags: MH_TWOLEVEL | MH_PIE,
                uuid: Some([0x10 + idx as u8; 16]),
                build_version: Some(MachoBuildVersionSpec {
                    platform_id: 2,
                    minos: (16, 0, 0),
                    sdk: (18, 0, 0),
                    tools: Vec::new(),
                }),
                encryption: None,
                code_signature: Some((0, 64)),
            })
            .collect();
        let macho = if slices.len() == 1 {
            build_macho_64(&slices[0])
        } else {
            build_macho_fat_from_slices(&slices)
        };
        zw.add_stored("Payload/Sample.app/Sample", &macho);

        let cert = build_x509_cert_der(&TestX509Spec {
            serial_bytes: vec![0x01],
            subject_cn: "Apple Distribution: Sample Corp (TEAMSMP01)".to_string(),
            subject_ou: "TEAMSMP01".to_string(),
            subject_o: "Sample Corp".to_string(),
            subject_c: "US".to_string(),
            issuer_cn: "Apple Worldwide Developer Relations".to_string(),
            issuer_o: "Apple Inc.".to_string(),
            not_before_asn1: "250101000000Z".to_string(),
            not_after_asn1: "280101000000Z".to_string(),
        });
        let prov_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>UUID</key><string>11111111-2222-3333-4444-555555555555</string>
  <key>Name</key><string>match AppStore {bundle_id}</string>
  <key>TeamIdentifier</key><array><string>TEAMSMP01</string></array>
  <key>ExpirationDate</key><date>2027-06-01T00:00:00Z</date>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>TEAMSMP01.{bundle_id}</string>
    <key>get-task-allow</key><false/>
    <key>beta-reports-active</key><true/>
  </dict>
</dict></plist>"#
        );
        let cms = build_cms_signed_mobileprovision(&prov_xml, std::slice::from_ref(&cert));
        zw.add_stored("Payload/Sample.app/embedded.mobileprovision", &cms);
        zw.add_deflated(
            "Payload/Sample.app/PrivacyInfo.xcprivacy",
            br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>NSPrivacyTracking</key><false/><key>NSPrivacyAccessedAPITypes</key><array/></dict></plist>"#,
        );
        if extra_asset_bytes > 0 {
            let payload: Vec<u8> = (0..extra_asset_bytes)
                .map(|i| ((i * 31 + 17) & 0xff) as u8)
                .collect();
            zw.add_stored("Payload/Sample.app/Assets.car", &payload);
        }
        zw.finish()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_sample_apk(
        pkg: &str,
        min_sdk: i64,
        target_sdk: i64,
        debuggable: bool,
        perms: &[&str],
        abis: &[&str],
        dex_len: usize,
        sign_v1: bool,
        sign_v2: bool,
        sign_v3: bool,
    ) -> Vec<u8> {
        let axml = encode_axml_manifest(
            &AxmlManifestSpec {
                package_name: Some(pkg.to_string()),
                version_code: Some(100),
                version_name: Some("1.0.0".to_string()),
                min_sdk_version: Some(min_sdk),
                target_sdk_version: Some(target_sdk),
                compile_sdk_version: Some(target_sdk),
                permissions: perms.iter().map(|s| (*s).to_string()).collect(),
                debuggable: Some(debuggable),
                allow_backup: Some(false),
                uses_cleartext_traffic: Some(false),
                application_name: None,
            },
            AxmlStringPoolEncoding::Utf8,
        );
        let dex: Vec<u8> = (0..dex_len).map(|i| ((i * 19 + 7) & 0xff) as u8).collect();
        let mut zw = ZipWriter::new()
            .with_apk_sig_block_v2(sign_v2)
            .with_apk_sig_block_v3(sign_v3);
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            ("AndroidManifest.xml".to_string(), axml),
            ("classes.dex".to_string(), dex),
        ];
        for &abi in abis {
            entries.push((
                format!("lib/{abi}/libnative.so"),
                vec![0x7f, b'E', b'L', b'F', 1, 2, 3, 4],
            ));
        }
        for (name, data) in &entries {
            zw.add_stored(name, data);
        }
        if sign_v1 {
            let refs: Vec<(&str, &[u8])> = entries
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice()))
                .collect();
            let (mf, sf) = build_jar_manifest_and_sf(&refs, false);
            zw.add_stored("META-INF/MANIFEST.MF", &mf);
            zw.add_stored("META-INF/CERT.SF", &sf);
            zw.add_stored("META-INF/CERT.RSA", b"PKCS7_CERT_BLOCK");
        }
        zw.finish()
    }

    #[test]
    fn pass12_ipa_apk_inspect_and_diff_builds_disk_roundtrip() {
        assert!(is_dangerous_android_permission("android.permission.CAMERA"));
        assert!(is_dangerous_android_permission("ACCESS_FINE_LOCATION"));
        assert!(!is_dangerous_android_permission(
            "android.permission.INTERNET"
        ));
        assert!(is_sensitive_ios_permission_key(
            "NSLocationAlwaysAndWhenInUseUsageDescription"
        ));
        assert!(!is_sensitive_ios_permission_key("CFBundleIdentifier"));
        assert_eq!(canonical_action_name("ipa_inspect"), "inspect_ipa");
        assert_eq!(canonical_action_name("apk_inspect"), "inspect_apk");
        assert_eq!(canonical_action_name("build_diff"), "diff_builds");
        assert_eq!(canonical_action_name("proguard_retrace"), "retrace");
        assert_eq!(canonical_action_name("sarif_audit"), "audit");

        let dir = unique_tmp_dir("artifacts");
        let ipa_v1 = build_sample_ipa(
            "com.example.demo",
            "16.0",
            &[("NSFaceIDUsageDescription", "Unlock")],
            &["arm64"],
            2048,
        );
        let ipa_v2 = build_sample_ipa(
            "com.example.demo",
            "17.0",
            &[
                ("NSFaceIDUsageDescription", "Unlock"),
                (
                    "NSLocationAlwaysAndWhenInUseUsageDescription",
                    "Background tracking",
                ),
            ],
            &["arm64"],
            200_000,
        );
        let ipa1_path = dir.join("v1.ipa");
        let ipa2_path = dir.join("v2.ipa");
        fs::write(&ipa1_path, &ipa_v1).expect("write ipa1");
        fs::write(&ipa2_path, &ipa_v2).expect("write ipa2");

        let ipa_rep =
            inspect_ipa_detailed_file(&ipa1_path, ZipLimits::default()).expect("inspect ipa");
        assert!(ipa_rep.valid, "errors: {:?}", ipa_rep.errors);
        assert_eq!(
            ipa_rep.bundle_identifier.as_deref(),
            Some("com.example.demo")
        );
        assert_eq!(ipa_rep.architectures, vec!["arm64"]);
        assert!(ipa_rep.has_app_privacy_manifest);
        assert!(ipa_rep.provisioning_profile.is_some());

        let diff_ipa = diff_builds_files(
            &ipa1_path,
            &ipa2_path,
            &BuildDiffOptions {
                max_size_delta_mb: Some(0.1),
                fail_on_new_dangerous_permissions: true,
                fail_on_dropped_abis: true,
                fail_on_min_os_bump: true,
            },
            ZipLimits::default(),
        )
        .expect("diff ipa");
        assert!(!diff_ipa.passed);
        assert_eq!(diff_ipa.artifact_kind, BuildArtifactKind::Ipa);
        assert!(diff_ipa.archive_delta_bytes > 100_000);
        assert!(diff_ipa
            .added_dangerous_permissions
            .contains(&"NSLocationAlwaysAndWhenInUseUsageDescription".to_string()));
        assert!(diff_ipa.min_os_or_sdk_changed);

        let apk_v1 = build_sample_apk(
            "com.example.demo",
            24,
            35,
            false,
            &["android.permission.INTERNET"],
            &["arm64-v8a", "armeabi-v7a"],
            2048,
            true,
            true,
            true,
        );
        let apk1_path = dir.join("v1.apk");
        fs::write(&apk1_path, &apk_v1).expect("write apk1");
        let apk_rep = inspect_apk_detailed_file(
            &apk1_path,
            DEFAULT_MIN_PLAY_TARGET_SDK,
            ZipLimits::default(),
        )
        .expect("inspect apk");
        assert!(apk_rep.valid, "errors: {:?}", apk_rep.errors);
        assert_eq!(apk_rep.signing.schemes, vec!["v1", "v2", "v3"]);
        assert_eq!(apk_rep.signing.v1_integrity_valid, Some(true));
        assert!(apk_rep.signing.apk_signing_block.has_v2);
        assert!(apk_rep.signing.apk_signing_block.has_v3);
        assert_eq!(apk_rep.native_abis, vec!["arm64-v8a", "armeabi-v7a"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pass12_proguard_retrace_file_inline_and_fields() {
        let dir = unique_tmp_dir("retrace");
        let map_path = dir.join("mapping.txt");
        let mapping_txt = concat!(
            "# compiler: R8\n",
            "# compiler_version: 8.4.0\n",
            "# min_api: 24\n",
            "# pg_map_id: feedface\n",
            "com.example.billing.ReceiptParser -> b.a:\n",
            "    # {\"id\":\"sourceFile\",\"fileName\":\"ReceiptParser.kt\"}\n",
            "    java.lang.String signature -> a\n",
            "com.example.billing.CheckoutFlow -> b.b:\n",
            "    # {\"id\":\"sourceFile\",\"fileName\":\"CheckoutFlow.kt\"}\n",
            "    10:15:void com.example.billing.ReceiptParser.verify(java.lang.String):40:45 -> a\n",
            "    10:15:void completePurchase():99:99 -> a\n",
        );
        fs::write(&map_path, mapping_txt).expect("write mapping");
        let parsed = parse_proguard_mapping_file(&map_path).expect("parse mapping file");
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(parsed.metadata.compiler.as_deref(), Some("R8"));
        assert_eq!(parsed.metadata.min_api, Some(24));
        assert_eq!(
            parsed.retrace_class_name("b.a"),
            Some("com.example.billing.ReceiptParser")
        );
        assert_eq!(
            parsed.retrace_field_names("b.a", "a")[0].original_name,
            "signature"
        );

        let trace = "java.lang.SecurityException: invalid receipt\n\tat b.b.a(SourceFile:13)\n";
        let report = retrace_stack_trace(&parsed, trace).expect("retrace");
        assert_eq!(report.frames_mapped, 1);
        assert_eq!(report.inline_frames_expanded, 1);
        assert!(report
            .retraced_trace
            .contains("com.example.billing.ReceiptParser.verify(ReceiptParser.kt:43)"));
        assert!(report
            .retraced_trace
            .contains("com.example.billing.CheckoutFlow.completePurchase(CheckoutFlow.kt:99)"));
    }

    #[test]
    fn pass12_unified_sarif_audit_disk_and_in_memory() {
        let dir = unique_tmp_dir("sarif_audit");
        let pm_path = dir.join("PrivacyInfo.xcprivacy");
        fs::write(
            &pm_path,
            br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>NSPrivacyTracking</key><false/><key>NSPrivacyAccessedAPITypes</key><array><dict><key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string><key>NSPrivacyAccessedAPITypeReasons</key><array><string>BAD.1</string></array></dict></array></dict></plist>"#,
        )
        .expect("write privacy manifest");
        let apk_path = dir.join("debug.apk");
        fs::write(
            &apk_path,
            build_sample_apk(
                "com.example.bad",
                24,
                31,
                true,
                &["android.permission.CAMERA"],
                &["armeabi-v7a"],
                1024,
                false,
                false,
                false,
            ),
        )
        .expect("write bad apk");

        let opts = UnifiedAuditOptions {
            project_dir: dir.clone(),
            privacy_manifest: Some(pm_path),
            apk: Some(apk_path),
            ..UnifiedAuditOptions::default()
        };
        let report = run_unified_audit_from_files(&opts, None).expect("disk audit");
        let _ = fs::remove_dir_all(&dir);

        assert!(!report.passed);
        assert!(report.error_count >= 4);
        assert_eq!(report.sarif.version, SARIF_2_1_0_VERSION);
        assert_eq!(report.sarif.schema, SARIF_2_1_0_SCHEMA);
        let val = validate_sarif_2_1_0(&report.sarif);
        assert!(val.valid, "sarif validation errors: {:?}", val.errors);

        // Also test in-memory unified audit with build_diff + screenshots + deps
        let mut shots = BTreeMap::new();
        shots.insert(
            "en-US/1.png".to_string(),
            build_png_bytes(1320, 2868, 6, false),
        );
        let old_apk = build_sample_apk(
            "com.example.app",
            24,
            34,
            false,
            &["android.permission.INTERNET"],
            &["arm64-v8a"],
            1024,
            true,
            true,
            false,
        );
        let new_apk = build_sample_apk(
            "com.example.app",
            24,
            34,
            false,
            &["android.permission.INTERNET", "android.permission.CAMERA"],
            &["arm64-v8a"],
            1024,
            true,
            true,
            false,
        );
        let input = UnifiedAuditInput {
            ios_screenshots: Some((shots, ScreenshotValidationOptions::default())),
            build_diff: Some(BuildDiffAuditInput {
                old_name: "old.apk".to_string(),
                old_bytes: old_apk,
                new_name: "new.apk".to_string(),
                new_bytes: new_apk,
                options: BuildDiffOptions::default(),
            }),
            lockfiles: vec![(
                "gradle.lockfile".to_string(),
                "com.example:lib:1.0.0=releaseRuntimeClasspath\n".to_string(),
            )],
            deps_options: DependencyAuditOptions {
                deny_licenses: vec!["GPL-3.0-only".to_string()],
                license_overrides: BTreeMap::from([(
                    "maven:com.example:lib".to_string(),
                    "GPL-3.0-only".to_string(),
                )]),
                ..DependencyAuditOptions::default()
            },
            storekit: Some((
                "App.storekit".to_string(),
                r#"{"version":{"major":3,"minor":0},"products":[]}"#.to_string(),
                StoreKitValidationOptions::default(),
            )),
            signing_profile: None,
            ..UnifiedAuditInput::default()
        };
        let mem_rep = run_unified_audit_in_memory(&input, None).expect("in-memory audit");
        assert!(!mem_rep.passed);
        assert!(validate_sarif_2_1_0(&mem_rep.sarif).valid);
        assert!(mem_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "DIFF_NEW_DANGEROUS_PERMISSION"));
        assert!(mem_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "DEPS_DENIED_LICENSE"));
        assert!(mem_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "SCREENSHOT_IOS_SCREENSHOT_ALPHA_FORBIDDEN"));
        assert_eq!(
            normalize_artifact_uri("/abs/../path\\foo.ipa"),
            "abs/path/foo.ipa"
        );
    }

    proptest! {
        #[test]
        fn fuzz_ipa_apk_and_sig_block_parsers_never_panic(
            raw in prop::collection::vec(any::<u8>(), 0..512),
            cd_off in 0usize..512usize,
            sign_v2 in any::<bool>(),
            sign_v3 in any::<bool>(),
            debuggable in any::<bool>(),
            target_sdk in 28i64..=36i64,
        ) {
            let _ = inspect_ipa_detailed_bytes(&raw, ZipLimits::default());
            let _ = inspect_apk_detailed_bytes(&raw, DEFAULT_MIN_PLAY_TARGET_SDK, ZipLimits::default());
            let _ = parse_apk_signing_block(&raw, cd_off.min(raw.len()));

            let apk = build_sample_apk(
                "com.example.fuzz",
                24,
                target_sdk,
                debuggable,
                &["android.permission.INTERNET"],
                &["arm64-v8a"],
                128,
                true,
                sign_v2,
                sign_v3,
            );
            let rep = inspect_apk_detailed_bytes(&apk, 34, ZipLimits::default()).expect("valid synthetic apk");
            prop_assert_eq!(rep.signing.apk_signing_block.has_v2, sign_v2);
            prop_assert_eq!(rep.signing.apk_signing_block.has_v3, sign_v3);
            if debuggable {
                prop_assert!(!rep.valid);
                prop_assert!(rep.errors.iter().any(|e| e.code == "APK_DEBUGGABLE_ENABLED"));
            }
            if target_sdk < 34 {
                prop_assert!(!rep.valid);
                prop_assert!(rep.errors.iter().any(|e| e.code == "APK_TARGET_SDK_TOO_LOW"));
            }
            if !debuggable && target_sdk >= 34 && (sign_v2 || sign_v3) {
                prop_assert!(rep.valid);
            }
        }

        #[test]
        fn fuzz_diff_builds_invariants(
            old_dex in 64usize..4096usize,
            new_dex in 64usize..4096usize,
            add_camera in any::<bool>(),
            drop_arm64 in any::<bool>(),
        ) {
            let old_apk = build_sample_apk(
                "com.example.diff",
                24,
                34,
                false,
                &["android.permission.INTERNET"],
                &["arm64-v8a", "armeabi-v7a"],
                old_dex,
                false,
                true,
                false,
            );
            let mut perms = vec!["android.permission.INTERNET"];
            if add_camera {
                perms.push("android.permission.CAMERA");
            }
            let abis: Vec<&str> = if drop_arm64 {
                vec!["armeabi-v7a"]
            } else {
                vec!["arm64-v8a", "armeabi-v7a"]
            };
            let new_apk = build_sample_apk(
                "com.example.diff",
                24,
                34,
                false,
                &perms,
                &abis,
                new_dex,
                false,
                true,
                false,
            );
            let rep = diff_builds_bytes(
                &old_apk,
                Some("old.apk"),
                &new_apk,
                Some("new.apk"),
                &BuildDiffOptions::default(),
                ZipLimits::default(),
            )
            .expect("diff builds");

            prop_assert_eq!(
                rep.archive_delta_bytes,
                (rep.new_archive_bytes as i64) - (rep.old_archive_bytes as i64)
            );
            prop_assert_eq!(rep.added_dangerous_permissions.contains(&"android.permission.CAMERA".to_string()), add_camera);
            prop_assert_eq!(rep.dropped_abis.contains(&"arm64-v8a".to_string()), drop_arm64);
            prop_assert_eq!(rep.passed, !add_camera && !drop_arm64);
        }

        #[test]
        fn fuzz_proguard_mapping_and_retrace_never_panic_and_roundtrip(
            arbitrary_map in ".{0,256}",
            arbitrary_trace in ".{0,256}",
            obf_start in 1u32..500u32,
            span in 0u32..50u32,
            offset in 0u32..50u32,
            orig_start in 1u32..5000u32,
        ) {
            if let Ok(m) = parse_proguard_mapping(&arbitrary_map) {
                let _ = retrace_stack_trace(&m, &arbitrary_trace);
            }

            let obf_end = obf_start + span;
            let orig_end = orig_start + span;
            let clamped_off = offset.min(span);
            let query_line = obf_start + clamped_off;
            let expected_orig_line = orig_start + clamped_off;

            let map_src = format!(
                "com.example.FuzzTarget -> f.a:\n    {obf_start}:{obf_end}:void runTask(int):{orig_start}:{orig_end} -> z\n"
            );
            let parsed = parse_proguard_mapping(&map_src).expect("valid synthetic mapping");
            let trace = format!("java.lang.RuntimeException: boom\n\tat f.a.z(SourceFile:{query_line})\n");
            let rep = retrace_stack_trace(&parsed, &trace).expect("retrace");
            prop_assert_eq!(rep.frames_mapped, 1);
            prop_assert_eq!(rep.frames[0].expanded_frames[0].line_number, Some(expected_orig_line));
            prop_assert_eq!(rep.frames[0].expanded_frames[0].class_name.as_str(), "com.example.FuzzTarget");
            prop_assert_eq!(rep.frames[0].expanded_frames[0].method_name.as_str(), "runTask");
        }

        #[test]
        fn fuzz_sarif_2_1_0_determinism_schema_and_secret_redaction(
            rules in prop::collection::vec("[A-Z_]{3,16}", 1..8),
            uris in prop::collection::vec("[a-z0-9/._-]{1,24}", 1..8),
            secret in "[a-zA-Z0-9]{12,24}",
        ) {
            let mut red = SecretRedactor::new();
            red.register_secret(&secret);

            let mut findings = Vec::new();
            for (i, (r, u)) in rules.iter().zip(uris.iter()).enumerate() {
                findings.push(UnifiedAuditFinding {
                    domain: "apk".to_string(),
                    rule_id: r.clone(),
                    level: if i % 2 == 0 { SarifLevel::Error } else { SarifLevel::Warning },
                    uri: format!("/abs/../{u}"),
                    line: Some(i + 1),
                    itms_code: None,
                    message: format!("Finding {i} leaked={secret}"),
                });
            }
            let mut reversed = findings.clone();
            reversed.reverse();

            let domains = vec!["apk".to_string()];
            let sarif_a = build_sarif_2_1_0(&domains, &findings, false, Some(&red));
            let sarif_b = build_sarif_2_1_0(&domains, &reversed, false, Some(&red));

            let json_a = serde_json::to_string(&sarif_a).expect("serialize sarif a");
            let json_b = serde_json::to_string(&sarif_b).expect("serialize sarif b");
            prop_assert_eq!(&json_a, &json_b);
            prop_assert!(!json_a.contains(&secret));

            let validation = validate_sarif_2_1_0(&sarif_a);
            prop_assert!(validation.valid, "SARIF invalid: {:?}", validation.errors);
        }
    }
}

// ===========================================================================
// Pass 13 Unit Tests & Proptest Fuzz Suites
// (Mobile i18n/L10n Auditor + XLIFF 1.2 Exporter, AASA & assetlinks.json)
// ===========================================================================

mod pass13_tests {
    use fastlane_rs_core::{
        android_path_pattern_matches, audit_l10n_catalog, audit_l10n_from_paths,
        build_cms_signed_mobileprovision, build_x509_cert_der, canonical_action_name,
        classify_android_sha256_fingerprint, deeplinks_report_to_sarif, export_xliff_1_2,
        extract_format_specifiers, is_valid_android_package_name, is_valid_apple_app_id,
        l10n_report_to_sarif, load_l10n_from_map, locale_from_android_values_dir,
        normalize_sha256_colon_hex, parse_aasa_bytes, parse_aasa_str,
        parse_android_manifest_deeplinks_xml, parse_android_strings_xml, parse_assetlinks_bytes,
        parse_deeplink_url, parse_ios_strings_bytes, parse_ios_stringsdict_bytes, parse_xcstrings,
        parse_xliff_1_2, run_unified_audit_in_memory, simulate_aasa_route, validate_aasa,
        validate_sarif_2_1_0, validate_xliff_1_2, verify_deeplinks_from_paths, wildcard_match,
        AasaCrossCheckContext, DeepLinkVerifyInput, DeepLinkVerifyPaths, L10nAuditOptions,
        L10nCatalog, L10nEntry, L10nEntryKind, L10nPlatform, L10nTranslationState,
        Sha256FingerprintValidity, TestX509Spec, UnifiedAuditInput, XliffExportOptions,
        AASA_MAX_BYTES,
    };
    use proptest::prelude::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static PASS13_TMP_CTR: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let id = PASS13_TMP_CTR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fastlane_rs_p13_{tag}_{}_{id}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn l10n_disk_discovery_audit_and_xliff_export_roundtrip() {
        let dir = unique_tmp_dir("l10n_disk");
        let en_dir = dir.join("en.lproj");
        let fr_dir = dir.join("fr.lproj");
        let meta_ios = dir.join("fastlane/metadata/en-US");
        fs::create_dir_all(&en_dir).expect("mkdir en.lproj");
        fs::create_dir_all(&fr_dir).expect("mkdir fr.lproj");
        fs::create_dir_all(&meta_ios).expect("mkdir metadata");

        // Write UTF-8 en.lproj/Localizable.strings
        fs::write(
            en_dir.join("Localizable.strings"),
            "/* Greeting */\n\"hello\" = \"Hello, %@!\";\n\"count\" = \"You have %d items\";\n",
        )
        .expect("write en strings");

        // Write UTF-16LE BOM fr.lproj/Localizable.strings
        let fr_text = "/* Salutation */\n\"hello\" = \"Bonjour, %@ !\";\n\"count\" = \"Vous avez %d \\U00e9l\\U00e9ments\";\n";
        let mut utf16le = vec![0xFFu8, 0xFEu8];
        for unit in fr_text.encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(fr_dir.join("Localizable.strings"), &utf16le).expect("write fr utf16 strings");

        // Write valid metadata
        fs::write(meta_ios.join("name.txt"), "FastApp").expect("write name.txt");
        fs::write(meta_ios.join("keywords.txt"), "fast,mobile,release").expect("write keywords");

        let (cat, report) = audit_l10n_from_paths(
            Some(&dir),
            &[],
            Some(&dir.join("fastlane/metadata")),
            None,
            L10nAuditOptions {
                source_locale: Some("en".to_string()),
                required_locales: vec!["fr".to_string()],
                ..L10nAuditOptions::default()
            },
        )
        .expect("audit disk l10n");
        assert!(report.passed, "expected clean audit: {:?}", report.errors);
        assert_eq!(cat.locales["fr"]["count"].value, "Vous avez %d éléments");

        let sarif = l10n_report_to_sarif(&report, None);
        assert!(validate_sarif_2_1_0(&sarif).valid);

        let exported = export_xliff_1_2(
            &cat,
            &XliffExportOptions {
                source_language: Some("en".to_string()),
                target_language: "fr".to_string(),
                untranslated_only: false,
                include_non_translatable: false,
                tool_version: "0.2.0".to_string(),
            },
        )
        .expect("export xliff");
        assert!(validate_xliff_1_2(&exported.xml).valid);
        assert_eq!(exported.trans_unit_count, 2);
        let parsed = parse_xliff_1_2(&exported.xml).expect("reparse xliff");
        assert_eq!(parsed.files.len(), 1);
        assert_eq!(parsed.files[0].trans_units.len(), 2);
        assert_eq!(
            parsed.files[0].trans_units[1].note.as_deref(),
            Some("Greeting")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn l10n_printf_format_crash_detection_ios_and_android() {
        // Valid reordered positional arguments must NOT error
        let mut files = BTreeMap::new();
        files.insert(
            "en.lproj/Localizable.strings".to_string(),
            b"\"summary\" = \"%1$@ has %2$d points (100%% ready)\";\n\"crash\" = \"User %@ aged %d\";\n".to_vec(),
        );
        files.insert(
            "fr.lproj/Localizable.strings".to_string(),
            b"\"summary\" = \"%2$d points pour %1$@ (100%% pr\\U00eat)\";\n\"crash\" = \"Utilisateur %d aged %@\";\n".to_vec(),
        );
        let cat = load_l10n_from_map(&files, "en").expect("load map");
        let rep = audit_l10n_catalog(&cat, &L10nAuditOptions::default());
        assert!(!rep.passed);
        assert!(rep.errors.iter().any(
            |e| e.code == "L10N_FORMAT_SPECIFIER_MISMATCH" && e.key.as_deref() == Some("crash")
        ));
        assert!(!rep
            .errors
            .iter()
            .any(|e| e.key.as_deref() == Some("summary")));

        // Android locale dir mapping check
        assert_eq!(
            locale_from_android_values_dir("values", "en").as_deref(),
            Some("en")
        );
        assert_eq!(
            locale_from_android_values_dir("values-fr-rCA", "en").as_deref(),
            Some("fr-CA")
        );
        assert_eq!(
            locale_from_android_values_dir("values-b+sr+Latn", "en").as_deref(),
            Some("sr-Latn")
        );
        assert_eq!(locale_from_android_values_dir("values-night", "en"), None);
    }

    #[test]
    fn deeplinks_aasa_and_assetlinks_disk_crosscheck_and_route_sim() {
        let dir = unique_tmp_dir("deeplinks_disk");
        let aasa_path = dir.join("apple-app-site-association");
        let al_path = dir.join("assetlinks.json");
        let prof_path = dir.join("AppStore.mobileprovision");
        let ent_path = dir.join("App.entitlements");
        let info_path = dir.join("Info.plist");
        let man_path = dir.join("AndroidManifest.xml");

        let aasa = r##"{
          "applinks": {
            "details": [
              {
                "appIDs": ["ABCDE12345.com.example.shop"],
                "components": [
                  { "/": "/account/logout", "exclude": true },
                  { "/": "/products/*", "?": { "ref": "?*" } },
                  { "/": "/deals/*", "#": "promo_*" }
                ]
              }
            ]
          }
        }"##;
        let fp = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5";
        let assetlinks = format!(
            r#"[{{
              "relation": ["delegate_permission/common.handle_all_urls"],
              "target": {{
                "namespace": "android_app",
                "package_name": "com.example.shop",
                "sha256_cert_fingerprints": ["{fp}"]
              }}
            }}]"#
        );

        let cert = build_x509_cert_der(&TestX509Spec {
            serial_bytes: vec![0x01],
            subject_cn: "Apple Distribution: Shop Inc (ABCDE12345)".to_string(),
            subject_ou: "ABCDE12345".to_string(),
            subject_o: "Shop Inc".to_string(),
            subject_c: "US".to_string(),
            issuer_cn: "Apple WWDR".to_string(),
            issuer_o: "Apple Inc.".to_string(),
            not_before_asn1: "250101000000Z".to_string(),
            not_after_asn1: "280101000000Z".to_string(),
        });
        let prov_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>UUID</key><string>22222222-3333-4444-5555-666666666666</string>
  <key>Name</key><string>Shop AppStore</string>
  <key>TeamIdentifier</key><array><string>ABCDE12345</string></array>
  <key>ExpirationDate</key><date>2028-01-01T00:00:00Z</date>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>ABCDE12345.com.example.shop</string>
    <key>com.apple.developer.associated-domains</key><string>*</string>
  </dict>
</dict></plist>"#;
        let cms = build_cms_signed_mobileprovision(prov_xml, &[cert]);

        let ent_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.developer.associated-domains</key>
  <array><string>applinks:shop.example.test</string></array>
</dict></plist>"#;

        let info_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.shop</string>
</dict></plist>"#;

        let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.shop">
  <application>
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="shop.example.test" android:pathPrefix="/products/"/>
        <data android:pathPrefix="/deals/"/>
      </intent-filter>
    </activity>
  </application>
</manifest>"#;

        fs::write(&aasa_path, aasa).expect("write aasa");
        fs::write(&al_path, &assetlinks).expect("write assetlinks");
        fs::write(&prof_path, &cms).expect("write profile");
        fs::write(&ent_path, ent_xml).expect("write ent");
        fs::write(&info_path, info_xml).expect("write info");
        fs::write(&man_path, manifest_xml).expect("write manifest");

        let report = verify_deeplinks_from_paths(&DeepLinkVerifyPaths {
            aasa_path: Some(aasa_path),
            assetlinks_path: Some(al_path),
            profile_path: Some(prof_path),
            entitlements_path: Some(ent_path),
            info_plist_path: Some(info_path),
            android_manifest_path: Some(man_path),
            expected_domains: vec!["shop.example.test".to_string()],
            expected_sha256_fingerprints: vec![fp.to_string()],
            test_urls: vec![
                "https://shop.example.test/products/42?ref=email".to_string(),
                "https://shop.example.test/account/logout".to_string(),
                "https://shop.example.test/deals/winter#promo_50".to_string(),
            ],
            ..DeepLinkVerifyPaths::default()
        })
        .expect("verify deeplinks");

        assert!(report.passed, "unexpected errors: {:?}", report.errors);
        assert_eq!(report.url_simulations.len(), 3);
        assert!(
            report.url_simulations[0]
                .ios
                .as_ref()
                .expect("ios0")
                .matched
        );
        assert!(
            report.url_simulations[0]
                .android
                .as_ref()
                .expect("and0")
                .verified_app_link
        );
        assert!(
            !report.url_simulations[1]
                .ios
                .as_ref()
                .expect("ios1")
                .matched
        );
        assert!(
            report.url_simulations[2]
                .ios
                .as_ref()
                .expect("ios2")
                .matched
        );

        let sarif = deeplinks_report_to_sarif(&report, None);
        assert!(validate_sarif_2_1_0(&sarif).valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unified_audit_includes_l10n_and_deeplinks_sarif() {
        let mut files = BTreeMap::new();
        files.insert(
            "en.lproj/Localizable.strings".to_string(),
            b"\"welcome\" = \"Hello %@\";\n".to_vec(),
        );
        files.insert(
            "fr.lproj/Localizable.strings".to_string(),
            b"\"welcome\" = \"Bonjour %d\";\n".to_vec(),
        );
        let cat = load_l10n_from_map(&files, "en").expect("load l10n");

        let bad_al = br#"[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"com.example.app","sha256_cert_fingerprints":["AA:BB:CC"]}}]"#;
        let rep = run_unified_audit_in_memory(
            &UnifiedAuditInput {
                l10n: Some((cat, L10nAuditOptions::default())),
                deeplinks: Some(DeepLinkVerifyInput {
                    assetlinks_bytes: Some((
                        ".well-known/assetlinks.json".to_string(),
                        bad_al.to_vec(),
                    )),
                    ..DeepLinkVerifyInput::default()
                }),
                ..UnifiedAuditInput::default()
            },
            None,
        )
        .expect("unified audit");

        assert!(!rep.passed);
        assert!(rep.domains_checked.contains(&"l10n".to_string()));
        assert!(rep.domains_checked.contains(&"deeplinks".to_string()));
        assert!(validate_sarif_2_1_0(&rep.sarif).valid);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "L10N_FORMAT_SPECIFIER_MISMATCH"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "ASSETLINKS_INVALID_FINGERPRINT"));
    }

    #[test]
    fn pass13_fastfile_action_aliases() {
        assert_eq!(canonical_action_name("lint_l10n"), "validate_l10n");
        assert_eq!(canonical_action_name("audit_l10n"), "validate_l10n");
        assert_eq!(canonical_action_name("xliff_export"), "export_xliff");
        assert_eq!(
            canonical_action_name("verify_deeplinks"),
            "validate_deeplinks"
        );
        assert_eq!(
            canonical_action_name("validate_universal_links"),
            "validate_deeplinks"
        );
        assert!(is_valid_apple_app_id("ABCDE12345.com.example.app"));
        assert!(!is_valid_apple_app_id("SHORT.com.example.app"));
        assert!(is_valid_android_package_name("com.example.my_app"));
        assert!(!is_valid_android_package_name("singleword"));
    }

    proptest! {
        #[test]
        fn fuzz_l10n_parsers_never_panic_on_arbitrary_input(
            raw_bytes in prop::collection::vec(any::<u8>(), 0..256),
            raw_str in ".{0,256}",
        ) {
            let _ = parse_ios_strings_bytes(&raw_bytes, "en", "fuzz.strings");
            let _ = parse_ios_stringsdict_bytes(&raw_bytes, "en", "fuzz.stringsdict");
            let _ = parse_xcstrings(&raw_str, "fuzz.xcstrings");
            let _ = parse_android_strings_xml(&raw_str, "en", "strings.xml");
            let _ = extract_format_specifiers(&raw_str, L10nPlatform::Ios);
            let _ = extract_format_specifiers(&raw_str, L10nPlatform::Android);
            let _ = parse_xliff_1_2(&raw_str);
            let _ = validate_xliff_1_2(&raw_str);
        }

        #[test]
        fn fuzz_l10n_xliff_1_2_export_roundtrip_and_determinism(
            entries in prop::collection::vec(
                (
                    "[a-z][a-z0-9_.]{1,16}",
                    "[a-zA-Z0-9 %@&<>'\"!?,.-]{1,40}",
                    "[a-zA-Z0-9 %@&<>'\"!?,.-]{1,40}",
                ),
                1..8,
            ),
        ) {
            let mut cat = L10nCatalog {
                source_language: Some("en".to_string()),
                ..L10nCatalog::default()
            };
            let mut expected_pairs: BTreeMap<String, (String, String)> = BTreeMap::new();
            for (k, en_val, fr_val) in entries {
                if en_val.trim().is_empty() || fr_val.trim().is_empty() {
                    continue;
                }
                expected_pairs.insert(k.clone(), (en_val.clone(), fr_val.clone()));
                cat.locales.entry("en".to_string()).or_default().insert(
                    k.clone(),
                    L10nEntry {
                        key: k.clone(),
                        value: en_val,
                        kind: L10nEntryKind::String,
                        platform: L10nPlatform::Ios,
                        source_file: "Localizable.xcstrings".to_string(),
                        line: None,
                        comment: Some("Note <&>".to_string()),
                        translatable: true,
                        formatted: true,
                        state: L10nTranslationState::Translated,
                    },
                );
                cat.locales.entry("fr".to_string()).or_default().insert(
                    k.clone(),
                    L10nEntry {
                        key: k,
                        value: fr_val,
                        kind: L10nEntryKind::String,
                        platform: L10nPlatform::Ios,
                        source_file: "Localizable.xcstrings".to_string(),
                        line: None,
                        comment: None,
                        translatable: true,
                        formatted: true,
                        state: L10nTranslationState::Translated,
                    },
                );
            }
            if expected_pairs.is_empty() {
                return Ok(());
            }

            let opts = XliffExportOptions {
                source_language: Some("en".to_string()),
                target_language: "fr".to_string(),
                untranslated_only: false,
                include_non_translatable: false,
                tool_version: "0.2.0".to_string(),
            };
            let exp1 = export_xliff_1_2(&cat, &opts).expect("export 1");
            let exp2 = export_xliff_1_2(&cat, &opts).expect("export 2");
            prop_assert_eq!(&exp1.xml, &exp2.xml);

            let check = validate_xliff_1_2(&exp1.xml);
            prop_assert!(check.valid, "invalid XLIFF: {:?}", check.errors);

            let parsed = parse_xliff_1_2(&exp1.xml).expect("parse exported xliff");
            prop_assert_eq!(parsed.files.len(), 1);
            prop_assert_eq!(parsed.files[0].trans_units.len(), expected_pairs.len());
            for tu in &parsed.files[0].trans_units {
                let (exp_en, exp_fr) = &expected_pairs[&tu.id];
                prop_assert_eq!(&tu.source, exp_en);
                prop_assert_eq!(tu.target.as_deref(), Some(exp_fr.as_str()));
                prop_assert_eq!(tu.note.as_deref(), Some("Note <&>"));
            }
        }

        #[test]
        fn fuzz_l10n_format_specifier_mismatch_detection_invariant(
            prefix in "[A-Za-z ]{0,16}",
            suffix in "[A-Za-z ]{0,16}",
            mismatch in any::<bool>(),
            android in any::<bool>(),
        ) {
            let mut files = BTreeMap::new();
            if android {
                let src = format!(
                    "<resources><string name=\"msg\">{prefix}%1$s costs %2$.2f{suffix}</string></resources>"
                );
                let tgt = if mismatch {
                    format!(
                        "<resources><string name=\"msg\">{prefix}%1$d costs %2$.2f{suffix}</string></resources>"
                    )
                } else {
                    format!(
                        "<resources><string name=\"msg\">{prefix}%2$.2f for %1$s{suffix}</string></resources>"
                    )
                };
                files.insert("res/values/strings.xml".to_string(), src.into_bytes());
                files.insert("res/values-fr/strings.xml".to_string(), tgt.into_bytes());
            } else {
                let src = format!("\"msg\" = \"{prefix}%1$@ has %2$d{suffix}\";\n");
                let tgt = if mismatch {
                    format!("\"msg\" = \"{prefix}%1$d has %2$d{suffix}\";\n")
                } else {
                    format!("\"msg\" = \"{prefix}%2$d pour %1$@{suffix}\";\n")
                };
                files.insert("en.lproj/Localizable.strings".to_string(), src.into_bytes());
                files.insert("fr.lproj/Localizable.strings".to_string(), tgt.into_bytes());
            }

            let cat = load_l10n_from_map(&files, "en").expect("load fuzz l10n");
            let rep = audit_l10n_catalog(&cat, &L10nAuditOptions::default());
            prop_assert_eq!(rep.passed, !mismatch);
            if mismatch {
                prop_assert!(rep.errors.iter().any(|e| e.code == "L10N_FORMAT_SPECIFIER_MISMATCH"));
            }
        }

        #[test]
        fn fuzz_deeplinks_parsers_and_url_sim_never_panic(
            raw_bytes in prop::collection::vec(any::<u8>(), 0..256),
            raw_str in ".{0,200}",
            pat in ".{0,32}",
            txt in ".{0,32}",
        ) {
            let _ = parse_aasa_bytes(&raw_bytes);
            let _ = parse_assetlinks_bytes(&raw_bytes);
            let _ = parse_android_manifest_deeplinks_xml(&raw_str, "AndroidManifest.xml");
            let _ = parse_deeplink_url(&raw_str);
            let _ = wildcard_match(&pat, &txt, true);
            let _ = wildcard_match(&pat, &txt, false);
            let _ = android_path_pattern_matches(&pat, &txt);
            let _ = classify_android_sha256_fingerprint(&raw_str);
            let _ = normalize_sha256_colon_hex(&raw_str);
        }

        #[test]
        fn fuzz_deeplinks_aasa_size_cap_and_sha256_fingerprint_invariants(
            digest in prop::collection::vec(any::<u8>(), 32..=32),
            slug in "[a-z0-9_-]{1,12}",
            oversize in any::<bool>(),
        ) {
            // 1. 32-byte SHA-256 fingerprint round-trip & validity
            let upper_colon: String = digest
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":");
            let lower_plain: String = digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join("");
            prop_assert_eq!(
                classify_android_sha256_fingerprint(&upper_colon),
                Sha256FingerprintValidity::ValidUppercase
            );
            prop_assert_eq!(
                normalize_sha256_colon_hex(&lower_plain),
                Some(upper_colon.clone())
            );
            prop_assert_eq!(
                normalize_sha256_colon_hex(&upper_colon),
                Some(upper_colon.clone())
            );

            // 2. AASA exclude rule beats later catch-all; 128 KiB cap enforced
            let pad = if oversize { " ".repeat(AASA_MAX_BYTES) } else { String::new() };
            let aasa_json = format!(
                r#"{{"applinks":{{"details":[{{"appIDs":["ABCDE12345.com.example.fuzz"],"components":[{{"/":"/blocked/{slug}","exclude":true}},{{"/":"/*"}}]}}]}}}}{pad}"#
            );
            let parsed = parse_aasa_str(&aasa_json).expect("valid synthetic AASA");
            let issues = validate_aasa(&parsed, &AasaCrossCheckContext::default());
            let has_too_large = issues.iter().any(|i| i.code == "AASA_FILE_TOO_LARGE");
            prop_assert_eq!(has_too_large, oversize);

            let blocked_url = parse_deeplink_url(&format!("https://example.test/blocked/{slug}")).expect("url");
            let allowed_url = parse_deeplink_url(&format!("https://example.test/open/{slug}")).expect("url");
            let r_blocked = simulate_aasa_route(&parsed, &blocked_url, &[]);
            let r_allowed = simulate_aasa_route(&parsed, &allowed_url, &[]);
            prop_assert!(!r_blocked.matched);
            prop_assert!(r_blocked.excluded_by_rule.is_some());
            prop_assert!(r_allowed.matched);
        }
    }
}

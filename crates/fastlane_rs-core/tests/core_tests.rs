use fastlane_rs_core::{
    base64url_decode, base64url_encode, bump_gradle, bump_plist, bump_semver,
    canonical_action_name, decode_jwt, execute_fastfile, get_plist_string, hmac_sha256, list_lanes,
    parse_appfile, parse_fastfile, parse_gradle_version, parse_matchfile, plan_lane, sha256,
    AppStoreConnectClient, AppStoreConnectJwtConfig, BuildNumberUpdate, ExecutionConfig,
    FastlaneError, GooglePlayClient, GooglePlayServiceAccountJwt, MockRouteResponse,
    PlayTrackRelease, PlayUploadParams, RecordingMockServer, StepPhase, StepStatus,
    TestFlightUploadParams, Value, VersionBumpKind, VersionCodeUpdate, VersionUpdate,
};
use proptest::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;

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
        Some(&Value::String("com.example.ios".to_string()))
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
}

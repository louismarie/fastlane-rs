# Parity Scoreboard — fastlane-rs

Upstream target: `fastlane/fastlane (Ruby)`

**Recorded Corpus Score:** `17/17` (100.0%) — Total eval time: `17.29 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_ios_beta_lane` | `fastfile-dsl` | PASS | 296 | steps=["ensure_git_status_clean", "increment_build_number", "build_app", "upload_to_testflight"] |
| `02_android_release_lane` | `fastfile-dsl` | PASS | 98 | steps=["gradle", "upload_to_play_store"] |
| `03_ios_multi_lane_private_hooks` | `fastfile-dsl` | PASS | 1027 | steps=["ensure_git_status_clean", "cocoapods", "match", "increment_build_number", "gym", "pilot", "slack"] |
| `04_env_interpolation_and_options` | `fastfile-dsl` | PASS | 421 | steps=["setup_ci", "build_app", "upload_to_testflight"] |
| `05_error_handler_recovery` | `execution-engine` | PASS | 205 | steps=["ensure_git_status_clean", "match", "UI.user_error!", "slack"] |
| `06_private_lane_direct_call_rejected` | `execution-engine` | PASS | 44 | rejected direct private_lane invocation |
| `07_appfile_matchfile_defaults` | `config-files` | PASS | 282 | steps=["match", "gym", "pilot"] |
| `08_default_platform_and_lanes_list` | `fastfile-dsl` | PASS | 226 | steps=["scan"] |
| `09_android_flavors_and_env_assign` | `fastfile-dsl` | PASS | 3046 | steps=["increment_version_code", "gradle", "supply", "slack"] |
| `10_plist_increment_build_and_patch` | `plist-mutation` | PASS | 157 | build=Some("88")->Some("89"), version=Some("1.4.2")->Some("1.4.3") |
| `11_plist_explicit_version_and_xml_escape` | `plist-mutation` | PASS | 53 | build=Some("100")->Some("205"), version=Some("2.0.0")->Some("2.1.0-rc&1") |
| `12_plist_major_bump_two_part_version` | `plist-mutation` | PASS | 61 | build=Some("1.4.99")->Some("1.4.100"), version=Some("2.1")->Some("3.0.0") |
| `13_gradle_groovy_default_config_bump` | `gradle-mutation` | PASS | 76 | kts=false, code=Some(42)->Some(43), name=Some("1.2.3")->Some("1.2.4") |
| `14_gradle_kotlin_dsl_bump` | `gradle-mutation` | PASS | 32 | kts=true, code=Some(100)->Some(250), name=Some("2.4.0")->Some("2.5.0") |
| `15_asc_jwt_es256_claims_parity` | `protocol-auth` | PASS | 436 | alg=ES256, kid=2X9R4HXF34, aud=appstoreconnect-v1, sig_len=64 |
| `16_http_mock_testflight_upload` | `http-mock-oracle` | PASS | 6654 | 5 HTTP calls verified: [GET /v1/apps?filter[bundleId]=com.example.ios, GET /v1/builds?filter[app]=app-9001&filter[version]=43, PATCH /v1/betaBuildLocalizations/loc-en-US, POST /v1/betaGroups/grp-beta-testers/relationships/builds, POST /v1/betaAppReviewSubmissions] |
| `17_http_mock_google_play_upload` | `http-mock-oracle` | PASS | 4179 | 4 HTTP calls verified: [POST /androidpublisher/v3/applications/com.example.android/edits, POST /upload/androidpublisher/v3/applications/com.example.android/edits/edit-500/bundles?uploadType=media, PUT /androidpublisher/v3/applications/com.example.android/edits/edit-500/tracks/production, POST /androidpublisher/v3/applications/com.example.android/edits/edit-500:commit] |

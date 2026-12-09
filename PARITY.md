# Parity Scoreboard — fastlane-rs

Upstream target: `fastlane/fastlane (Ruby)`

**Recorded Corpus Score:** `47/47` (100.0%) — Total eval time: `6665.40 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_ios_beta_lane` | `fastfile-dsl` | PASS | 426 | steps=["ensure_git_status_clean", "increment_build_number", "build_app", "upload_to_testflight"] |
| `02_android_release_lane` | `fastfile-dsl` | PASS | 132 | steps=["gradle", "upload_to_play_store"] |
| `03_ios_multi_lane_private_hooks` | `fastfile-dsl` | PASS | 299 | steps=["ensure_git_status_clean", "cocoapods", "match", "increment_build_number", "gym", "pilot", "slack"] |
| `04_env_interpolation_and_options` | `fastfile-dsl` | PASS | 366 | steps=["setup_ci", "build_app", "upload_to_testflight"] |
| `05_error_handler_recovery` | `execution-engine` | PASS | 207 | steps=["ensure_git_status_clean", "match", "UI.user_error!", "slack"] |
| `06_private_lane_direct_call_rejected` | `execution-engine` | PASS | 50 | rejected direct private_lane invocation |
| `07_appfile_matchfile_defaults` | `config-files` | PASS | 260 | steps=["match", "gym", "pilot"] |
| `08_default_platform_and_lanes_list` | `fastfile-dsl` | PASS | 757 | steps=["scan"] |
| `09_android_flavors_and_env_assign` | `fastfile-dsl` | PASS | 287 | steps=["increment_version_code", "gradle", "supply", "slack"] |
| `10_plist_increment_build_and_patch` | `plist-mutation` | PASS | 161 | build=Some("88")->Some("89"), version=Some("1.4.2")->Some("1.4.3") |
| `11_plist_explicit_version_and_xml_escape` | `plist-mutation` | PASS | 65 | build=Some("100")->Some("205"), version=Some("2.0.0")->Some("2.1.0-rc&1") |
| `12_plist_major_bump_two_part_version` | `plist-mutation` | PASS | 113 | build=Some("1.4.99")->Some("1.4.100"), version=Some("2.1")->Some("3.0.0") |
| `13_gradle_groovy_default_config_bump` | `gradle-mutation` | PASS | 136 | kts=false, code=Some(42)->Some(43), name=Some("1.2.3")->Some("1.2.4") |
| `14_gradle_kotlin_dsl_bump` | `gradle-mutation` | PASS | 81 | kts=true, code=Some(100)->Some(250), name=Some("2.4.0")->Some("2.5.0") |
| `15_asc_jwt_es256_claims_parity` | `protocol-auth` | PASS | 7995 | alg=ES256, kid=2X9R4HXF34, aud=appstoreconnect-v1, sig_len=64 |
| `16_http_mock_testflight_upload` | `http-mock-oracle` | PASS | 6295 | 5 HTTP calls verified: [GET /v1/apps?filter[bundleId]=com.example.ios, GET /v1/builds?filter[app]=app-9001&filter[version]=43, PATCH /v1/betaBuildLocalizations/loc-en-US, POST /v1/betaGroups/grp-beta-testers/relationships/builds, POST /v1/betaAppReviewSubmissions] |
| `17_http_mock_google_play_upload` | `http-mock-oracle` | PASS | 5731 | 4 HTTP calls verified: [POST /androidpublisher/v3/applications/com.example.android/edits, POST /upload/androidpublisher/v3/applications/com.example.android/edits/edit-500/bundles?uploadType=media, PUT /androidpublisher/v3/applications/com.example.android/edits/edit-500/tracks/production, POST /androidpublisher/v3/applications/com.example.android/edits/edit-500:commit] |
| `18_jwt_es256_real_p8_sign_and_verify` | `crypto-auth` | PASS | 49177 | ES256 P-256 verified=true, sig_len=64, tamper_rejected=true |
| `19_jwt_rs256_service_account_oauth_exchange` | `crypto-auth` | PASS | 364439 | RS256 verified=true, sig_len=256, oauth_token=Bearer, tamper_rejected=true |
| `20_match_vault_pbkdf2_openssl_interop` | `match-vault` | PASS | 5311513 | kdf=pbkdf2_sha256, salt=0102030405060708, interop=live-openssl-bidirectional |
| `21_match_vault_legacy_evp_md5_openssl_interop` | `match-vault` | PASS | 541577 | kdf=evp_bytes_to_key_md5, salt=aabbccddeeff0011, interop=live-openssl-bidirectional |
| `22_mobileprovision_cms_development_profile` | `provisioning-profile` | PASS | 272 | uuid=A1B2C3D4-E5F6-4789-ABCD-0123456789AB, type=Development, devices=2, entitlements=4 |
| `23_mobileprovision_cms_appstore_profile` | `provisioning-profile` | PASS | 158 | uuid=11112222-3333-4444-5555-666677778888, type=AppStore, devices=0, entitlements=4 |
| `24_deliver_ios_metadata_valid` | `store-metadata` | PASS | 138 | platform=ios, valid=true, locales=2, errors=0, warnings=0 |
| `25_deliver_ios_metadata_limit_violations` | `store-metadata` | PASS | 93 | platform=ios, valid=false, locales=1, errors=6, warnings=0 |
| `26_supply_android_metadata_valid` | `store-metadata` | PASS | 73 | platform=android, valid=true, locales=2, errors=0, warnings=0 |
| `27_supply_android_metadata_limit_violations` | `store-metadata` | PASS | 168 | platform=android, valid=false, locales=1, errors=4, warnings=0 |
| `28_build_log_xcodebuild_to_junit` | `build-log` | PASS | 184 | tool=Xcodebuild, errors=1, warnings=1, tests=3 (failed=1, skipped=1) |
| `29_build_log_gradle_to_junit` | `build-log` | PASS | 87 | tool=Gradle, errors=1, warnings=1, tests=3 (failed=1, skipped=1) |
| `30_deliverfile_gymfile_appfile_overrides` | `config-files` | PASS | 390 | steps=["gym", "deliver"] |
| `31_dotenv_flavor_precedence` | `config-files` | PASS | 197 | flavors=["staging", "ci"], checked=9 keys |
| `32_stateful_http_chunked_testflight_upload` | `stateful-http-upload` | PASS | 87895 | chunks=4, bytes=210, http_calls=11, build_id=build-4, sha256=a1189fb092e4.. |
| `33_stateful_http_google_play_staged_rollout` | `stateful-http-upload` | PASS | 141158 | oauth+4 Play calls verified, edit=edit-1, vc=250, committed=true |
| `34_ipa_inspect_bplist00_mobileprovision_macho` | `binary-inspector` | PASS | 2550 | format=Binary, bundle=Some("com.example.rocket"), macho=Some("fat") ["arm64", "x86_64"], profile=true |
| `35_ipa_inspect_xml_plist_thin_arm64` | `binary-inspector` | PASS | 2101 | format=Xml, bundle=Some("com.example.shop"), macho=Some("thin") ["arm64"], profile=true |
| `36_aab_inspect_proto_manifest_signing` | `binary-inspector` | PASS | 1422 | kind=Aab, manifest=Protobuf, pkg=Some("com.example.android.prod"), vc=Some(842), signed=true, abis=["arm64-v8a", "armeabi-v7a"] |
| `37_apk_inspect_axml_manifest_v2_signing` | `binary-inspector` | PASS | 1198 | kind=Apk, manifest=BinaryAxml, pkg=Some("com.example.android.legacy"), vc=Some(205), signed=true, abis=["arm64-v8a", "x86_64"] |
| `38_archive_zip_bomb_and_traversal_rejected` | `archive-security` | PASS | 99598 | traversal_rejected=true, zip_bomb_rejected=true, corrupt_rejected=true |
| `39_testflight_external_groups_pagination_whatsnew_expire` | `stateful-http-upload` | PASS | 11498 | groups=["grp-qa", "grp-vip"], locales=["en-US", "fr-FR", "ja-JP"], expired=["bld-308"], pages=6, retries=0 |
| `40_testflight_429_retry_after_and_503_recovery` | `stateful-http-upload` | PASS | 7648 | groups=["grp-ext-1"], locales=["en-US"], expired=["bld-411"], pages=2, retries=3 |
| `41_google_play_track_promotion_and_staged_rollout` | `stateful-http-upload` | PASS | 8078 | statuses=["draft", "inProgress", "inProgress", "completed"], http_retries=0, conflict_retries=0 |
| `42_google_play_409_and_429_retry_recovery` | `stateful-http-upload` | PASS | 9334 | statuses=["inProgress"], http_retries=1, conflict_retries=1 |
| `43_fastfile_before_each_after_each_shared_values` | `fastfile-dsl` | PASS | 491 | steps=["ensure_git_status_clean", "UI.message", "UI.message", "increment_build_number", "UI.message", "gym", "UI.success", "UI.message", "slack"] |
| `44_fastfile_import_confinement_and_cycle_detection` | `fastfile-dsl` | PASS | 300 | steps=["match", "gym", "pilot"], cycle_rejected=true, escape_rejected=true |
| `45_build_cmd_gym_scan_xcodebuild_argv` | `build-tooling` | PASS | 94 | gym -> xcodebuild (18 args); scan -> xcodebuild (18 args) |
| `46_build_cmd_gradle_gradlew_argv` | `build-tooling` | PASS | 51 | gradle -> ./gradlew (9 args) |
| `47_cobertura_and_junit_aggregation` | `build-log` | PASS | 162 | junit=3/5 passed (fail=1, skip=1), cobertura=4/5 lines (80.00%) |

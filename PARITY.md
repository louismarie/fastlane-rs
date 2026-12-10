# Parity Scoreboard — fastlane-rs

Upstream target: `fastlane/fastlane (Ruby)`

**Recorded Corpus Score:** `122/122` (100.0%) — Total eval time: `3083.91 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_ios_beta_lane` | `fastfile-dsl` | PASS | 409 | steps=["ensure_git_status_clean", "increment_build_number", "build_app", "upload_to_testflight"] |
| `02_android_release_lane` | `fastfile-dsl` | PASS | 196 | steps=["gradle", "upload_to_play_store"] |
| `03_ios_multi_lane_private_hooks` | `fastfile-dsl` | PASS | 241 | steps=["ensure_git_status_clean", "cocoapods", "match", "increment_build_number", "gym", "pilot", "slack"] |
| `04_env_interpolation_and_options` | `fastfile-dsl` | PASS | 368 | steps=["setup_ci", "build_app", "upload_to_testflight"] |
| `05_error_handler_recovery` | `execution-engine` | PASS | 150 | steps=["ensure_git_status_clean", "match", "UI.user_error!", "slack"] |
| `06_private_lane_direct_call_rejected` | `execution-engine` | PASS | 29 | rejected direct private_lane invocation |
| `07_appfile_matchfile_defaults` | `config-files` | PASS | 262 | steps=["match", "gym", "pilot"] |
| `08_default_platform_and_lanes_list` | `fastfile-dsl` | PASS | 127 | steps=["scan"] |
| `09_android_flavors_and_env_assign` | `fastfile-dsl` | PASS | 187 | steps=["increment_version_code", "gradle", "supply", "slack"] |
| `10_plist_increment_build_and_patch` | `plist-mutation` | PASS | 82 | build=Some("88")->Some("89"), version=Some("1.4.2")->Some("1.4.3") |
| `11_plist_explicit_version_and_xml_escape` | `plist-mutation` | PASS | 30 | build=Some("100")->Some("205"), version=Some("2.0.0")->Some("2.1.0-rc&1") |
| `12_plist_major_bump_two_part_version` | `plist-mutation` | PASS | 34 | build=Some("1.4.99")->Some("1.4.100"), version=Some("2.1")->Some("3.0.0") |
| `13_gradle_groovy_default_config_bump` | `gradle-mutation` | PASS | 49 | kts=false, code=Some(42)->Some(43), name=Some("1.2.3")->Some("1.2.4") |
| `14_gradle_kotlin_dsl_bump` | `gradle-mutation` | PASS | 23 | kts=true, code=Some(100)->Some(250), name=Some("2.4.0")->Some("2.5.0") |
| `15_asc_jwt_es256_claims_parity` | `protocol-auth` | PASS | 207 | alg=ES256, kid=2X9R4HXF34, aud=appstoreconnect-v1, sig_len=64 |
| `16_http_mock_testflight_upload` | `http-mock-oracle` | PASS | 1991 | 5 HTTP calls verified: [GET /v1/apps?filter[bundleId]=com.example.ios, GET /v1/builds?filter[app]=app-9001&filter[version]=43, PATCH /v1/betaBuildLocalizations/loc-en-US, POST /v1/betaGroups/grp-beta-testers/relationships/builds, POST /v1/betaAppReviewSubmissions] |
| `17_http_mock_google_play_upload` | `http-mock-oracle` | PASS | 1347 | 4 HTTP calls verified: [POST /androidpublisher/v3/applications/com.example.android/edits, POST /upload/androidpublisher/v3/applications/com.example.android/edits/edit-500/bundles?uploadType=media, PUT /androidpublisher/v3/applications/com.example.android/edits/edit-500/tracks/production, POST /androidpublisher/v3/applications/com.example.android/edits/edit-500:commit] |
| `18_jwt_es256_real_p8_sign_and_verify` | `crypto-auth` | PASS | 28911 | ES256 P-256 verified=true, sig_len=64, tamper_rejected=true |
| `19_jwt_rs256_service_account_oauth_exchange` | `crypto-auth` | PASS | 167807 | RS256 verified=true, sig_len=256, oauth_token=Bearer, tamper_rejected=true |
| `20_match_vault_pbkdf2_openssl_interop` | `match-vault` | PASS | 2190645 | kdf=pbkdf2_sha256, salt=0102030405060708, interop=live-openssl-bidirectional |
| `21_match_vault_legacy_evp_md5_openssl_interop` | `match-vault` | PASS | 302419 | kdf=evp_bytes_to_key_md5, salt=aabbccddeeff0011, interop=live-openssl-bidirectional |
| `22_mobileprovision_cms_development_profile` | `provisioning-profile` | PASS | 217 | uuid=A1B2C3D4-E5F6-4789-ABCD-0123456789AB, type=Development, devices=2, entitlements=4 |
| `23_mobileprovision_cms_appstore_profile` | `provisioning-profile` | PASS | 89 | uuid=11112222-3333-4444-5555-666677778888, type=AppStore, devices=0, entitlements=4 |
| `24_deliver_ios_metadata_valid` | `store-metadata` | PASS | 98 | platform=ios, valid=true, locales=2, errors=0, warnings=0 |
| `25_deliver_ios_metadata_limit_violations` | `store-metadata` | PASS | 99 | platform=ios, valid=false, locales=1, errors=6, warnings=0 |
| `26_supply_android_metadata_valid` | `store-metadata` | PASS | 65 | platform=android, valid=true, locales=2, errors=0, warnings=0 |
| `27_supply_android_metadata_limit_violations` | `store-metadata` | PASS | 86 | platform=android, valid=false, locales=1, errors=4, warnings=0 |
| `28_build_log_xcodebuild_to_junit` | `build-log` | PASS | 81 | tool=Xcodebuild, errors=1, warnings=1, tests=3 (failed=1, skipped=1) |
| `29_build_log_gradle_to_junit` | `build-log` | PASS | 40 | tool=Gradle, errors=1, warnings=1, tests=3 (failed=1, skipped=1) |
| `30_deliverfile_gymfile_appfile_overrides` | `config-files` | PASS | 257 | steps=["gym", "deliver"] |
| `31_dotenv_flavor_precedence` | `config-files` | PASS | 72 | flavors=["staging", "ci"], checked=9 keys |
| `32_stateful_http_chunked_testflight_upload` | `stateful-http-upload` | PASS | 65776 | chunks=4, bytes=210, http_calls=11, build_id=build-4, sha256=a1189fb092e4.. |
| `33_stateful_http_google_play_staged_rollout` | `stateful-http-upload` | PASS | 70395 | oauth+4 Play calls verified, edit=edit-1, vc=250, committed=true |
| `34_ipa_inspect_bplist00_mobileprovision_macho` | `binary-inspector` | PASS | 1222 | format=Binary, bundle=Some("com.example.rocket"), macho=Some("fat") ["arm64", "x86_64"], profile=true |
| `35_ipa_inspect_xml_plist_thin_arm64` | `binary-inspector` | PASS | 851 | format=Xml, bundle=Some("com.example.shop"), macho=Some("thin") ["arm64"], profile=true |
| `36_aab_inspect_proto_manifest_signing` | `binary-inspector` | PASS | 528 | kind=Aab, manifest=Protobuf, pkg=Some("com.example.android.prod"), vc=Some(842), signed=true, abis=["arm64-v8a", "armeabi-v7a"] |
| `37_apk_inspect_axml_manifest_v2_signing` | `binary-inspector` | PASS | 635 | kind=Apk, manifest=BinaryAxml, pkg=Some("com.example.android.legacy"), vc=Some(205), signed=true, abis=["arm64-v8a", "x86_64"] |
| `38_archive_zip_bomb_and_traversal_rejected` | `archive-security` | PASS | 50799 | traversal_rejected=true, zip_bomb_rejected=true, corrupt_rejected=true |
| `39_testflight_external_groups_pagination_whatsnew_expire` | `stateful-http-upload` | PASS | 4295 | groups=["grp-qa", "grp-vip"], locales=["en-US", "fr-FR", "ja-JP"], expired=["bld-308"], pages=6, retries=0 |
| `40_testflight_429_retry_after_and_503_recovery` | `stateful-http-upload` | PASS | 3781 | groups=["grp-ext-1"], locales=["en-US"], expired=["bld-411"], pages=2, retries=3 |
| `41_google_play_track_promotion_and_staged_rollout` | `stateful-http-upload` | PASS | 4147 | statuses=["draft", "inProgress", "inProgress", "completed"], http_retries=0, conflict_retries=0 |
| `42_google_play_409_and_429_retry_recovery` | `stateful-http-upload` | PASS | 2516 | statuses=["inProgress"], http_retries=1, conflict_retries=1 |
| `43_fastfile_before_each_after_each_shared_values` | `fastfile-dsl` | PASS | 638 | steps=["ensure_git_status_clean", "UI.message", "UI.message", "increment_build_number", "UI.message", "gym", "UI.success", "UI.message", "slack"] |
| `44_fastfile_import_confinement_and_cycle_detection` | `fastfile-dsl` | PASS | 213 | steps=["match", "gym", "pilot"], cycle_rejected=true, escape_rejected=true |
| `45_build_cmd_gym_scan_xcodebuild_argv` | `build-tooling` | PASS | 56 | gym -> xcodebuild (18 args); scan -> xcodebuild (18 args) |
| `46_build_cmd_gradle_gradlew_argv` | `build-tooling` | PASS | 28 | gradle -> ./gradlew (9 args) |
| `47_cobertura_and_junit_aggregation` | `build-log` | PASS | 95 | junit=3/5 passed (fail=1, skip=1), cobertura=4/5 lines (80.00%) |
| `48_pbxproj_increment_version_and_build_preserves_comments` | `pbxproj-mutation` | PASS | 318 | changes=4 |
| `49_pbxproj_update_app_id_and_code_signing_settings` | `pbxproj-mutation` | PASS | 568 | changes=5 |
| `50_x509_cert_parse_der_pem_fingerprints` | `x509-signing` | PASS | 26263 | v3 serial=01A2B3C4D5E6 OU=Some("TEAM123456") sha1=072eec9921.. (openssl-x509=verified) |
| `51_signing_verify_valid_appstore_and_wildcard_bundle` | `x509-signing` | PASS | 421 | valid=true matched=true codes=[] |
| `52_signing_verify_expired_cert_and_profile_rejected` | `x509-signing` | PASS | 348 | valid=false matched=true codes=["cert_expired", "profile_expired"] |
| `53_signing_verify_team_mismatch_and_cert_not_in_profile` | `x509-signing` | PASS | 725 | valid=false matched=false codes=["certificate_not_in_profile", "team_id_mismatch", "expected_team_id_mismatch", "bundle_id_mismatch"] |
| `54_signing_verify_entitlement_and_profile_type_mismatch` | `x509-signing` | PASS | 677 | valid=false matched=true codes=["cert_profile_type_mismatch", "entitlement_get_task_allow_invalid", "entitlement_aps_mismatch"] |
| `55_deliver_preflight_valid_screenshots_and_html_preview` | `deliver-preflight` | PASS | 212 | platform=ios valid=true meta_err=0 shot_err=0 html=2030B |
| `56_deliver_preflight_png_alpha_and_bad_dimensions_rejected` | `deliver-preflight` | PASS | 206 | platform=ios valid=false meta_err=0 shot_err=4 html=2560B |
| `57_deliver_html_preview_xss_escaping_and_url_safety` | `deliver-preflight` | PASS | 134 | platform=ios valid=false meta_err=1 shot_err=0 html=1607B |
| `58_supply_android_screenshots_and_feature_graphic_validation` | `deliver-preflight` | PASS | 172 | platform=android valid=false meta_err=0 shot_err=2 html=2447B |
| `59_ci_changelog_from_git_commits_and_merge_filtering` | `ci-helpers` | PASS | 556 | excl_lines=2 incl_lines=3 only_lines=1 fl_changelog_matched=true |
| `60_fastfile_lane_return_values_and_is_ci_providers` | `ci-helpers` | PASS | 489 | ci_cases=4 return_value=ios-3.1.0 |
| `61_slack_block_kit_live_webhook_and_secret_redaction` | `ci-helpers` | PASS | 1349 | http_posts=1 blocks=4 secrets_scrubbed=true |
| `62_global_secret_redaction_trace_and_errors` | `security-audit` | PASS | 306 | error_handler=true leaked_count=0 markers_present=true |
| `63_privacy_manifest_valid_xml_and_bplist00` | `privacy-manifest` | PASS | 398 | valid=true apis=5 issues=0 bplist00_checked=true |
| `64_privacy_manifest_invalid_reason_codes_rejected` | `privacy-manifest` | PASS | 184 | valid=false apis=3 issues=4 bplist00_checked=true |
| `65_privacy_manifest_embedded_in_ipa_and_frameworks` | `privacy-manifest` | PASS | 575 | manifests=2 valid=false issues=2 |
| `66_export_options_plist_parse_and_generate_roundtrip` | `export-options` | PASS | 687 | export_options_cases=4 ok=true |
| `67_export_options_plist_invalid_method_and_manual_signing_errors` | `export-options` | PASS | 37 | export_options_cases=1 ok=true |
| `68_apk_manifest_mf_valid_sha256_integrity` | `apk-integrity` | PASS | 1764 | valid=true verified=4 tampered=0 unsigned=0 missing=0 |
| `69_apk_manifest_mf_tampered_dex_and_unsigned_entry_detected` | `apk-integrity` | PASS | 1118 | valid=false verified=2 tampered=1 unsigned=1 missing=0 |
| `70_aab_manifest_mf_integrity_verification` | `apk-integrity` | PASS | 1583 | valid=true verified=4 tampered=0 unsigned=0 missing=0 |
| `71_gradle_signing_configs_and_sdk_parse_groovy_kts` | `gradle-mutation` | PASS | 106 | gradle_config mode=parse cases=2 ok=true |
| `72_gradle_update_app_id_sdks_and_signing_config` | `gradle-mutation` | PASS | 106 | gradle_config mode=update cases=2 ok=true |
| `73_google_play_proguard_mapping_upload_live_http` | `stateful-http-upload` | PASS | 1476 | vc=612 deob_types=["proguard"] retries=0 calls=5 |
| `74_scanfile_supplyfile_snapfile_pluginfile_parsing` | `config-files` | PASS | 155 | scan_scheme=Some("MyAppTests") supply_track=Some("beta") snap_devices=3 plugins=3 |
| `75_config_precedence_cli_over_toolfile_over_appfile` | `config-files` | PASS | 356 | steps=5 precedence_ok=true |
| `76_doctor_preflight_healthy_ios_and_android_project` | `doctor-preflight` | PASS | 4098 | ok=true run=10 errors=0 warnings=0 |
| `77_doctor_preflight_catches_real_rejection_causes` | `doctor-preflight` | PASS | 5201 | ok=false run=8 errors=14 warnings=1 |
| `78_ci_annotations_github_gitlab_bitrise_circleci` | `ci-helpers` | PASS | 467 | providers=4 annotations=2 leaked=0 |
| `79_ipa_inspect_reports_embedded_privacy_manifests` | `binary-inspector` | PASS | 1263 | format=Binary, bundle=Some("com.example.wallet"), macho=Some("thin") ["arm64"], profile=false |
| `80_apk_manifest_mf_sha1_legacy_and_missing_entry_detected` | `apk-integrity` | PASS | 1028 | valid=false verified=2 tampered=0 unsigned=0 missing=1 |
| `81_google_play_native_symbols_and_proguard_retry_recovery` | `stateful-http-upload` | PASS | 2021 | vc=880 deob_types=["proguard", "nativeCode"] retries=1 calls=7 |
| `82_doctor_cli_json_and_annotations_redaction_audit` | `security-audit` | PASS | 1062 | ok=false run=2 errors=2 warnings=0 |
| `83_coverage_lcov_parse_and_gate_pass` | `coverage-gate` | PASS | 171 | passed=true line=9000 branch=7500 fn=10000 files=2 violations=0 |
| `84_coverage_lcov_threshold_failure_and_annotations` | `coverage-gate` | PASS | 389 | passed=false line=6250 branch=5000 fn=6666 files=2 violations=5 |
| `85_coverage_cobertura_per_file_and_methods` | `coverage-gate` | PASS | 121 | passed=true line=8000 branch=7500 fn=5000 files=1 violations=0 |
| `86_coverage_jacoco_xml_android_kotlin` | `coverage-gate` | PASS | 144 | passed=true line=8500 branch=8750 fn=8750 files=2 violations=0 |
| `87_coverage_multi_format_merge_lcov_cobertura_jacoco` | `coverage-gate` | PASS | 86 | passed=true line=8000 branch=10000 fn=10000 files=3 violations=0 |
| `88_appicon_valid_ios_marketing_and_multi_size` | `ios-preflight` | PASS | 75 | valid=true slots=4 mkt1024=true errors=0 warnings=0 |
| `89_appicon_valid_xcode14_single_universal_1024` | `ios-preflight` | PASS | 26 | valid=true slots=1 mkt1024=true errors=0 warnings=0 |
| `90_appicon_rejects_alpha_channel_and_bad_dimensions` | `ios-preflight` | PASS | 57 | valid=false slots=3 mkt1024=true errors=3 warnings=1 |
| `91_appicon_missing_marketing_icon_rejected` | `ios-preflight` | PASS | 80 | valid=false slots=2 mkt1024=false errors=1 warnings=0 |
| `92_entitlements_valid_against_appstore_profile` | `ios-preflight` | PASS | 468 | valid=true keys=4 errors=0 warnings=0 |
| `93_entitlements_itms_90046_aps_and_app_group_mismatch` | `ios-preflight` | PASS | 123 | valid=false keys=4 errors=5 warnings=0 |
| `94_entitlements_itms_90163_associated_domains_and_keychain` | `ios-preflight` | PASS | 116 | valid=false keys=2 errors=3 warnings=0 |
| `95_google_play_rollout_halt_resume_complete_lifecycle` | `stateful-http-upload` | PASS | 2686 | steps=[halt->halted,resume->inProgress,complete->completed] conflicts=0 http_retries=0 |
| `96_google_play_rollout_invalid_transitions_and_409_recovery` | `stateful-http-upload` | PASS | 4060 | steps=[resume:rejected,halt->halted,resume:rejected,complete->completed,halt:rejected] conflicts=1 http_retries=1 |
| `97_google_play_inapp_products_batch_sync_live_http` | `stateful-http-upload` | PASS | 2091 | created=["coins_pack_500"] updated=["remove_ads"] unchanged=["pro_lifetime"] retries=1 |
| `98_google_play_inapp_products_validation_errors` | `stateful-http-upload` | PASS | 122 | valid=false products=3 errors=10 warnings=2 |
| `99_fastfile_migrate_analyzer_real_world_ios_android` | `migration-analyzer` | PASS | 598 | clean=true lanes=3 compat=9230 native=11 supported=0 sh=1 unsup=1 |
| `100_fastfile_migrate_analyzer_fallback_ruby_constructs` | `migration-analyzer` | PASS | 172 | clean=false lanes=1 compat=8000 native=4 supported=0 sh=0 unsup=1 |
| `101_init_scaffolder_ios_android_cross_parse_verified` | `project-scaffolder` | PASS | 1990 | platforms=[ios:7,android:4,cross:8] total_files=19 |
| `102_doctor_preflight_appicon_and_entitlements_integration` | `doctor-preflight` | PASS | 2264 | ok=false run=4 errors=4 warnings=0 |
| `103_axml_utf8_release_ready_apk` | `android-axml` | PASS | 1037 | enc=Utf8 pkg=Some("com.example.shop.release") vc=Some(2045) debuggable=Some(false) perms=3 ready=true errs=0 warns=0 |
| `104_axml_utf16le_string_pool_unicode_manifest` | `android-axml` | PASS | 1059 | enc=Utf16Le pkg=Some("com.example.global.app") vc=Some(8801) debuggable=Some(false) perms=2 ready=true errs=0 warns=0 |
| `105_axml_rejects_debuggable_true_release_blocker` | `android-axml` | PASS | 751 | enc=Utf8 pkg=Some("com.example.debugleak") vc=Some(102) debuggable=Some(true) perms=1 ready=false errs=1 warns=0 |
| `106_axml_low_target_sdk_and_cleartext_warnings` | `android-axml` | PASS | 175 | enc=Utf16Le pkg=Some("com.example.legacy") vc=Some(77) debuggable=Some(false) perms=2 ready=true errs=0 warns=2 |
| `107_axml_malformed_and_deep_chunks_rejected` | `android-axml` | PASS | 150 | rejected_malformed_chunks=6/6 |
| `108_ipa_appex_valid_widget_and_notification_extension` | `ios-preflight` | PASS | 1536 | valid=true exts=2 itms=[] errs=0 warns=0 |
| `109_ipa_appex_itms_90473_and_90362_version_mismatch` | `ios-preflight` | PASS | 1209 | valid=false exts=2 itms=[ITMS-90473,ITMS-90362] errs=2 warns=0 |
| `110_ipa_appex_itms_90347_bundle_id_prefix_mismatch` | `ios-preflight` | PASS | 1351 | valid=false exts=2 itms=[ITMS-90347,ITMS-90347] errs=2 warns=0 |
| `111_ipa_itms_90683_missing_usage_descriptions` | `ios-preflight` | PASS | 1418 | valid=false exts=0 itms=[ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683] errs=6 warns=0 |
| `112_ipa_export_compliance_its_app_uses_non_exempt_encryption` | `ios-preflight` | PASS | 1510 | Missing(valid=true), Missing(valid=false), NonExemptMissingCode(valid=false), NonExemptWithCode(valid=true), InvalidType(valid=false) |
| `113_testflight_csv_rfc4180_quoting_dedup_and_groups` | `testflight-testers` | PASS | 114 | rows=6 valid=3 dups=1 invalid=2 |
| `114_testflight_csv_malformed_unterminated_quote_rejected` | `testflight-testers` | PASS | 24 | rejected_malformed_csv=3/3 |
| `115_testflight_bulk_sync_live_http_409_and_429_recovery` | `stateful-http-upload` | PASS | 78324 | created=2 exists=1 grp_upd=1 retries=3 http_reqs=13 |
| `116_testflight_bulk_sync_fail_on_invalid_and_missing_group` | `stateful-http-upload` | PASS | 14363 | expected_error_matched=true http_reqs=0 |
| `117_fastfile_call_graph_multi_platform_dot_and_json` | `call-graph` | PASS | 608 | lanes=5(pub=2,priv=3) edges=2 cycles=0 dead_priv=0 actions=7 |
| `118_fastfile_call_graph_cycle_detection` | `call-graph` | PASS | 240 | lanes=5(pub=2,priv=3) edges=5 cycles=2 dead_priv=0 actions=0 |
| `119_fastfile_call_graph_unreachable_dead_private_lanes` | `call-graph` | PASS | 210 | lanes=5(pub=1,priv=4) edges=2 cycles=0 dead_priv=2 actions=3 |
| `120_fastfile_call_graph_with_imported_fastfile` | `call-graph` | PASS | 356 | lanes=3(pub=1,priv=2) edges=1 cycles=0 dead_priv=1 actions=4 |
| `121_doctor_apk_axml_debuggable_release_blocker` | `doctor-preflight` | PASS | 3093 | ok=false run=2 errors=1 warnings=0 |
| `122_doctor_ipa_appex_itms_preflight_integration` | `doctor-preflight` | PASS | 1526 | ok=false run=2 errors=3 warnings=0 |

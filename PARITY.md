# Parity Scoreboard — fastlane-rs

Upstream target: `fastlane/fastlane (Ruby)`

**Recorded Corpus Score:** `244/244` (100.0%) — Total eval time: `4688.81 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_ios_beta_lane` | `fastfile-dsl` | PASS | 744 | steps=["ensure_git_status_clean", "increment_build_number", "build_app", "upload_to_testflight"] |
| `02_android_release_lane` | `fastfile-dsl` | PASS | 279 | steps=["gradle", "upload_to_play_store"] |
| `03_ios_multi_lane_private_hooks` | `fastfile-dsl` | PASS | 549 | steps=["ensure_git_status_clean", "cocoapods", "match", "increment_build_number", "gym", "pilot", "slack"] |
| `04_env_interpolation_and_options` | `fastfile-dsl` | PASS | 2488 | steps=["setup_ci", "build_app", "upload_to_testflight"] |
| `05_error_handler_recovery` | `execution-engine` | PASS | 358 | steps=["ensure_git_status_clean", "match", "UI.user_error!", "slack"] |
| `06_private_lane_direct_call_rejected` | `execution-engine` | PASS | 48 | rejected direct private_lane invocation |
| `07_appfile_matchfile_defaults` | `config-files` | PASS | 997 | steps=["match", "gym", "pilot"] |
| `08_default_platform_and_lanes_list` | `fastfile-dsl` | PASS | 236 | steps=["scan"] |
| `09_android_flavors_and_env_assign` | `fastfile-dsl` | PASS | 2142 | steps=["increment_version_code", "gradle", "supply", "slack"] |
| `10_plist_increment_build_and_patch` | `plist-mutation` | PASS | 197 | build=Some("88")->Some("89"), version=Some("1.4.2")->Some("1.4.3") |
| `11_plist_explicit_version_and_xml_escape` | `plist-mutation` | PASS | 59 | build=Some("100")->Some("205"), version=Some("2.0.0")->Some("2.1.0-rc&1") |
| `12_plist_major_bump_two_part_version` | `plist-mutation` | PASS | 65 | build=Some("1.4.99")->Some("1.4.100"), version=Some("2.1")->Some("3.0.0") |
| `13_gradle_groovy_default_config_bump` | `gradle-mutation` | PASS | 74 | kts=false, code=Some(42)->Some(43), name=Some("1.2.3")->Some("1.2.4") |
| `14_gradle_kotlin_dsl_bump` | `gradle-mutation` | PASS | 42 | kts=true, code=Some(100)->Some(250), name=Some("2.4.0")->Some("2.5.0") |
| `15_asc_jwt_es256_claims_parity` | `protocol-auth` | PASS | 437 | alg=ES256, kid=2X9R4HXF34, aud=appstoreconnect-v1, sig_len=64 |
| `16_http_mock_testflight_upload` | `http-mock-oracle` | PASS | 13514 | 5 HTTP calls verified: [GET /v1/apps?filter[bundleId]=com.example.ios, GET /v1/builds?filter[app]=app-9001&filter[version]=43, PATCH /v1/betaBuildLocalizations/loc-en-US, POST /v1/betaGroups/grp-beta-testers/relationships/builds, POST /v1/betaAppReviewSubmissions] |
| `17_http_mock_google_play_upload` | `http-mock-oracle` | PASS | 5567 | 4 HTTP calls verified: [POST /androidpublisher/v3/applications/com.example.android/edits, POST /upload/androidpublisher/v3/applications/com.example.android/edits/edit-500/bundles?uploadType=media, PUT /androidpublisher/v3/applications/com.example.android/edits/edit-500/tracks/production, POST /androidpublisher/v3/applications/com.example.android/edits/edit-500:commit] |
| `18_jwt_es256_real_p8_sign_and_verify` | `crypto-auth` | PASS | 40808 | ES256 P-256 verified=true, sig_len=64, tamper_rejected=true |
| `19_jwt_rs256_service_account_oauth_exchange` | `crypto-auth` | PASS | 232104 | RS256 verified=true, sig_len=256, oauth_token=Bearer, tamper_rejected=true |
| `20_match_vault_pbkdf2_openssl_interop` | `match-vault` | PASS | 2247698 | kdf=pbkdf2_sha256, salt=0102030405060708, interop=live-openssl-bidirectional |
| `21_match_vault_legacy_evp_md5_openssl_interop` | `match-vault` | PASS | 279125 | kdf=evp_bytes_to_key_md5, salt=aabbccddeeff0011, interop=live-openssl-bidirectional |
| `22_mobileprovision_cms_development_profile` | `provisioning-profile` | PASS | 169 | uuid=A1B2C3D4-E5F6-4789-ABCD-0123456789AB, type=Development, devices=2, entitlements=4 |
| `23_mobileprovision_cms_appstore_profile` | `provisioning-profile` | PASS | 89 | uuid=11112222-3333-4444-5555-666677778888, type=AppStore, devices=0, entitlements=4 |
| `24_deliver_ios_metadata_valid` | `store-metadata` | PASS | 70 | platform=ios, valid=true, locales=2, errors=0, warnings=0 |
| `25_deliver_ios_metadata_limit_violations` | `store-metadata` | PASS | 45 | platform=ios, valid=false, locales=1, errors=6, warnings=0 |
| `26_supply_android_metadata_valid` | `store-metadata` | PASS | 36 | platform=android, valid=true, locales=2, errors=0, warnings=0 |
| `27_supply_android_metadata_limit_violations` | `store-metadata` | PASS | 26 | platform=android, valid=false, locales=1, errors=4, warnings=0 |
| `28_build_log_xcodebuild_to_junit` | `build-log` | PASS | 89 | tool=Xcodebuild, errors=1, warnings=1, tests=3 (failed=1, skipped=1) |
| `29_build_log_gradle_to_junit` | `build-log` | PASS | 41 | tool=Gradle, errors=1, warnings=1, tests=3 (failed=1, skipped=1) |
| `30_deliverfile_gymfile_appfile_overrides` | `config-files` | PASS | 330 | steps=["gym", "deliver"] |
| `31_dotenv_flavor_precedence` | `config-files` | PASS | 81 | flavors=["staging", "ci"], checked=9 keys |
| `32_stateful_http_chunked_testflight_upload` | `stateful-http-upload` | PASS | 48952 | chunks=4, bytes=210, http_calls=11, build_id=build-4, sha256=a1189fb092e4.. |
| `33_stateful_http_google_play_staged_rollout` | `stateful-http-upload` | PASS | 61266 | oauth+4 Play calls verified, edit=edit-1, vc=250, committed=true |
| `34_ipa_inspect_bplist00_mobileprovision_macho` | `binary-inspector` | PASS | 1331 | format=Binary, bundle=Some("com.example.rocket"), macho=Some("fat") ["arm64", "x86_64"], profile=true |
| `35_ipa_inspect_xml_plist_thin_arm64` | `binary-inspector` | PASS | 1005 | format=Xml, bundle=Some("com.example.shop"), macho=Some("thin") ["arm64"], profile=true |
| `36_aab_inspect_proto_manifest_signing` | `binary-inspector` | PASS | 968 | kind=Aab, manifest=Protobuf, pkg=Some("com.example.android.prod"), vc=Some(842), signed=true, abis=["arm64-v8a", "armeabi-v7a"] |
| `37_apk_inspect_axml_manifest_v2_signing` | `binary-inspector` | PASS | 659 | kind=Apk, manifest=BinaryAxml, pkg=Some("com.example.android.legacy"), vc=Some(205), signed=true, abis=["arm64-v8a", "x86_64"] |
| `38_archive_zip_bomb_and_traversal_rejected` | `archive-security` | PASS | 52159 | traversal_rejected=true, zip_bomb_rejected=true, corrupt_rejected=true |
| `39_testflight_external_groups_pagination_whatsnew_expire` | `stateful-http-upload` | PASS | 4294 | groups=["grp-qa", "grp-vip"], locales=["en-US", "fr-FR", "ja-JP"], expired=["bld-308"], pages=6, retries=0 |
| `40_testflight_429_retry_after_and_503_recovery` | `stateful-http-upload` | PASS | 4099 | groups=["grp-ext-1"], locales=["en-US"], expired=["bld-411"], pages=2, retries=3 |
| `41_google_play_track_promotion_and_staged_rollout` | `stateful-http-upload` | PASS | 4014 | statuses=["draft", "inProgress", "inProgress", "completed"], http_retries=0, conflict_retries=0 |
| `42_google_play_409_and_429_retry_recovery` | `stateful-http-upload` | PASS | 2649 | statuses=["inProgress"], http_retries=1, conflict_retries=1 |
| `43_fastfile_before_each_after_each_shared_values` | `fastfile-dsl` | PASS | 432 | steps=["ensure_git_status_clean", "UI.message", "UI.message", "increment_build_number", "UI.message", "gym", "UI.success", "UI.message", "slack"] |
| `44_fastfile_import_confinement_and_cycle_detection` | `fastfile-dsl` | PASS | 217 | steps=["match", "gym", "pilot"], cycle_rejected=true, escape_rejected=true |
| `45_build_cmd_gym_scan_xcodebuild_argv` | `build-tooling` | PASS | 59 | gym -> xcodebuild (18 args); scan -> xcodebuild (18 args) |
| `46_build_cmd_gradle_gradlew_argv` | `build-tooling` | PASS | 29 | gradle -> ./gradlew (9 args) |
| `47_cobertura_and_junit_aggregation` | `build-log` | PASS | 102 | junit=3/5 passed (fail=1, skip=1), cobertura=4/5 lines (80.00%) |
| `48_pbxproj_increment_version_and_build_preserves_comments` | `pbxproj-mutation` | PASS | 356 | changes=4 |
| `49_pbxproj_update_app_id_and_code_signing_settings` | `pbxproj-mutation` | PASS | 639 | changes=5 |
| `50_x509_cert_parse_der_pem_fingerprints` | `x509-signing` | PASS | 25151 | v3 serial=01A2B3C4D5E6 OU=Some("TEAM123456") sha1=072eec9921.. (openssl-x509=verified) |
| `51_signing_verify_valid_appstore_and_wildcard_bundle` | `x509-signing` | PASS | 437 | valid=true matched=true codes=[] |
| `52_signing_verify_expired_cert_and_profile_rejected` | `x509-signing` | PASS | 360 | valid=false matched=true codes=["cert_expired", "profile_expired"] |
| `53_signing_verify_team_mismatch_and_cert_not_in_profile` | `x509-signing` | PASS | 407 | valid=false matched=false codes=["certificate_not_in_profile", "team_id_mismatch", "expected_team_id_mismatch", "bundle_id_mismatch"] |
| `54_signing_verify_entitlement_and_profile_type_mismatch` | `x509-signing` | PASS | 358 | valid=false matched=true codes=["cert_profile_type_mismatch", "entitlement_get_task_allow_invalid", "entitlement_aps_mismatch"] |
| `55_deliver_preflight_valid_screenshots_and_html_preview` | `deliver-preflight` | PASS | 122 | platform=ios valid=true meta_err=0 shot_err=0 html=2030B |
| `56_deliver_preflight_png_alpha_and_bad_dimensions_rejected` | `deliver-preflight` | PASS | 147 | platform=ios valid=false meta_err=0 shot_err=4 html=2560B |
| `57_deliver_html_preview_xss_escaping_and_url_safety` | `deliver-preflight` | PASS | 68 | platform=ios valid=false meta_err=1 shot_err=0 html=1607B |
| `58_supply_android_screenshots_and_feature_graphic_validation` | `deliver-preflight` | PASS | 113 | platform=android valid=false meta_err=0 shot_err=2 html=2447B |
| `59_ci_changelog_from_git_commits_and_merge_filtering` | `ci-helpers` | PASS | 294 | excl_lines=2 incl_lines=3 only_lines=1 fl_changelog_matched=true |
| `60_fastfile_lane_return_values_and_is_ci_providers` | `ci-helpers` | PASS | 251 | ci_cases=4 return_value=ios-3.1.0 |
| `61_slack_block_kit_live_webhook_and_secret_redaction` | `ci-helpers` | PASS | 1015 | http_posts=1 blocks=4 secrets_scrubbed=true |
| `62_global_secret_redaction_trace_and_errors` | `security-audit` | PASS | 324 | error_handler=true leaked_count=0 markers_present=true |
| `63_privacy_manifest_valid_xml_and_bplist00` | `privacy-manifest` | PASS | 413 | valid=true apis=5 issues=0 bplist00_checked=true |
| `64_privacy_manifest_invalid_reason_codes_rejected` | `privacy-manifest` | PASS | 187 | valid=false apis=3 issues=4 bplist00_checked=true |
| `65_privacy_manifest_embedded_in_ipa_and_frameworks` | `privacy-manifest` | PASS | 600 | manifests=2 valid=false issues=2 |
| `66_export_options_plist_parse_and_generate_roundtrip` | `export-options` | PASS | 541 | export_options_cases=4 ok=true |
| `67_export_options_plist_invalid_method_and_manual_signing_errors` | `export-options` | PASS | 38 | export_options_cases=1 ok=true |
| `68_apk_manifest_mf_valid_sha256_integrity` | `apk-integrity` | PASS | 1354 | valid=true verified=4 tampered=0 unsigned=0 missing=0 |
| `69_apk_manifest_mf_tampered_dex_and_unsigned_entry_detected` | `apk-integrity` | PASS | 1130 | valid=false verified=2 tampered=1 unsigned=1 missing=0 |
| `70_aab_manifest_mf_integrity_verification` | `apk-integrity` | PASS | 1360 | valid=true verified=4 tampered=0 unsigned=0 missing=0 |
| `71_gradle_signing_configs_and_sdk_parse_groovy_kts` | `gradle-mutation` | PASS | 93 | gradle_config mode=parse cases=2 ok=true |
| `72_gradle_update_app_id_sdks_and_signing_config` | `gradle-mutation` | PASS | 124 | gradle_config mode=update cases=2 ok=true |
| `73_google_play_proguard_mapping_upload_live_http` | `stateful-http-upload` | PASS | 1651 | vc=612 deob_types=["proguard"] retries=0 calls=5 |
| `74_scanfile_supplyfile_snapfile_pluginfile_parsing` | `config-files` | PASS | 168 | scan_scheme=Some("MyAppTests") supply_track=Some("beta") snap_devices=3 plugins=3 |
| `75_config_precedence_cli_over_toolfile_over_appfile` | `config-files` | PASS | 361 | steps=5 precedence_ok=true |
| `76_doctor_preflight_healthy_ios_and_android_project` | `doctor-preflight` | PASS | 877446 | ok=true run=10 errors=0 warnings=0 |
| `77_doctor_preflight_catches_real_rejection_causes` | `doctor-preflight` | PASS | 6647 | ok=false run=8 errors=14 warnings=1 |
| `78_ci_annotations_github_gitlab_bitrise_circleci` | `ci-helpers` | PASS | 607 | providers=4 annotations=2 leaked=0 |
| `79_ipa_inspect_reports_embedded_privacy_manifests` | `binary-inspector` | PASS | 1671 | format=Binary, bundle=Some("com.example.wallet"), macho=Some("thin") ["arm64"], profile=false |
| `80_apk_manifest_mf_sha1_legacy_and_missing_entry_detected` | `apk-integrity` | PASS | 1554 | valid=false verified=2 tampered=0 unsigned=0 missing=1 |
| `81_google_play_native_symbols_and_proguard_retry_recovery` | `stateful-http-upload` | PASS | 3033 | vc=880 deob_types=["proguard", "nativeCode"] retries=1 calls=7 |
| `82_doctor_cli_json_and_annotations_redaction_audit` | `security-audit` | PASS | 1576 | ok=false run=2 errors=2 warnings=0 |
| `83_coverage_lcov_parse_and_gate_pass` | `coverage-gate` | PASS | 291 | passed=true line=9000 branch=7500 fn=10000 files=2 violations=0 |
| `84_coverage_lcov_threshold_failure_and_annotations` | `coverage-gate` | PASS | 532 | passed=false line=6250 branch=5000 fn=6666 files=2 violations=5 |
| `85_coverage_cobertura_per_file_and_methods` | `coverage-gate` | PASS | 199 | passed=true line=8000 branch=7500 fn=5000 files=1 violations=0 |
| `86_coverage_jacoco_xml_android_kotlin` | `coverage-gate` | PASS | 289 | passed=true line=8500 branch=8750 fn=8750 files=2 violations=0 |
| `87_coverage_multi_format_merge_lcov_cobertura_jacoco` | `coverage-gate` | PASS | 142 | passed=true line=8000 branch=10000 fn=10000 files=3 violations=0 |
| `88_appicon_valid_ios_marketing_and_multi_size` | `ios-preflight` | PASS | 123 | valid=true slots=4 mkt1024=true errors=0 warnings=0 |
| `89_appicon_valid_xcode14_single_universal_1024` | `ios-preflight` | PASS | 44 | valid=true slots=1 mkt1024=true errors=0 warnings=0 |
| `90_appicon_rejects_alpha_channel_and_bad_dimensions` | `ios-preflight` | PASS | 98 | valid=false slots=3 mkt1024=true errors=3 warnings=1 |
| `91_appicon_missing_marketing_icon_rejected` | `ios-preflight` | PASS | 69 | valid=false slots=2 mkt1024=false errors=1 warnings=0 |
| `92_entitlements_valid_against_appstore_profile` | `ios-preflight` | PASS | 394 | valid=true keys=4 errors=0 warnings=0 |
| `93_entitlements_itms_90046_aps_and_app_group_mismatch` | `ios-preflight` | PASS | 246 | valid=false keys=4 errors=5 warnings=0 |
| `94_entitlements_itms_90163_associated_domains_and_keychain` | `ios-preflight` | PASS | 248 | valid=false keys=2 errors=3 warnings=0 |
| `95_google_play_rollout_halt_resume_complete_lifecycle` | `stateful-http-upload` | PASS | 4407 | steps=[halt->halted,resume->inProgress,complete->completed] conflicts=0 http_retries=0 |
| `96_google_play_rollout_invalid_transitions_and_409_recovery` | `stateful-http-upload` | PASS | 7884 | steps=[resume:rejected,halt->halted,resume:rejected,complete->completed,halt:rejected] conflicts=1 http_retries=1 |
| `97_google_play_inapp_products_batch_sync_live_http` | `stateful-http-upload` | PASS | 9886 | created=["coins_pack_500"] updated=["remove_ads"] unchanged=["pro_lifetime"] retries=1 |
| `98_google_play_inapp_products_validation_errors` | `stateful-http-upload` | PASS | 120 | valid=false products=3 errors=10 warnings=2 |
| `99_fastfile_migrate_analyzer_real_world_ios_android` | `migration-analyzer` | PASS | 497 | clean=true lanes=3 compat=9230 native=11 supported=0 sh=1 unsup=1 |
| `100_fastfile_migrate_analyzer_fallback_ruby_constructs` | `migration-analyzer` | PASS | 280 | clean=false lanes=1 compat=8000 native=4 supported=0 sh=0 unsup=1 |
| `101_init_scaffolder_ios_android_cross_parse_verified` | `project-scaffolder` | PASS | 3276 | platforms=[ios:7,android:4,cross:8] total_files=19 |
| `102_doctor_preflight_appicon_and_entitlements_integration` | `doctor-preflight` | PASS | 3626 | ok=false run=4 errors=4 warnings=0 |
| `103_axml_utf8_release_ready_apk` | `android-axml` | PASS | 1765 | enc=Utf8 pkg=Some("com.example.shop.release") vc=Some(2045) debuggable=Some(false) perms=3 ready=true errs=0 warns=0 |
| `104_axml_utf16le_string_pool_unicode_manifest` | `android-axml` | PASS | 1966 | enc=Utf16Le pkg=Some("com.example.global.app") vc=Some(8801) debuggable=Some(false) perms=2 ready=true errs=0 warns=0 |
| `105_axml_rejects_debuggable_true_release_blocker` | `android-axml` | PASS | 1298 | enc=Utf8 pkg=Some("com.example.debugleak") vc=Some(102) debuggable=Some(true) perms=1 ready=false errs=1 warns=0 |
| `106_axml_low_target_sdk_and_cleartext_warnings` | `android-axml` | PASS | 250 | enc=Utf16Le pkg=Some("com.example.legacy") vc=Some(77) debuggable=Some(false) perms=2 ready=true errs=0 warns=2 |
| `107_axml_malformed_and_deep_chunks_rejected` | `android-axml` | PASS | 260 | rejected_malformed_chunks=6/6 |
| `108_ipa_appex_valid_widget_and_notification_extension` | `ios-preflight` | PASS | 4876 | valid=true exts=2 itms=[] errs=0 warns=0 |
| `109_ipa_appex_itms_90473_and_90362_version_mismatch` | `ios-preflight` | PASS | 2861 | valid=false exts=2 itms=[ITMS-90473,ITMS-90362] errs=2 warns=0 |
| `110_ipa_appex_itms_90347_bundle_id_prefix_mismatch` | `ios-preflight` | PASS | 2150 | valid=false exts=2 itms=[ITMS-90347,ITMS-90347] errs=2 warns=0 |
| `111_ipa_itms_90683_missing_usage_descriptions` | `ios-preflight` | PASS | 2471 | valid=false exts=0 itms=[ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683] errs=6 warns=0 |
| `112_ipa_export_compliance_its_app_uses_non_exempt_encryption` | `ios-preflight` | PASS | 2382 | Missing(valid=true), Missing(valid=false), NonExemptMissingCode(valid=false), NonExemptWithCode(valid=true), InvalidType(valid=false) |
| `113_testflight_csv_rfc4180_quoting_dedup_and_groups` | `testflight-testers` | PASS | 229 | rows=6 valid=3 dups=1 invalid=2 |
| `114_testflight_csv_malformed_unterminated_quote_rejected` | `testflight-testers` | PASS | 61 | rejected_malformed_csv=3/3 |
| `115_testflight_bulk_sync_live_http_409_and_429_recovery` | `stateful-http-upload` | PASS | 90565 | created=2 exists=1 grp_upd=1 retries=3 http_reqs=13 |
| `116_testflight_bulk_sync_fail_on_invalid_and_missing_group` | `stateful-http-upload` | PASS | 15071 | expected_error_matched=true http_reqs=0 |
| `117_fastfile_call_graph_multi_platform_dot_and_json` | `call-graph` | PASS | 363 | lanes=5(pub=2,priv=3) edges=2 cycles=0 dead_priv=0 actions=7 |
| `118_fastfile_call_graph_cycle_detection` | `call-graph` | PASS | 244 | lanes=5(pub=2,priv=3) edges=5 cycles=2 dead_priv=0 actions=0 |
| `119_fastfile_call_graph_unreachable_dead_private_lanes` | `call-graph` | PASS | 222 | lanes=5(pub=1,priv=4) edges=2 cycles=0 dead_priv=2 actions=3 |
| `120_fastfile_call_graph_with_imported_fastfile` | `call-graph` | PASS | 192 | lanes=3(pub=1,priv=2) edges=1 cycles=0 dead_priv=1 actions=4 |
| `121_doctor_apk_axml_debuggable_release_blocker` | `doctor-preflight` | PASS | 49502 | ok=false run=2 errors=1 warnings=0 |
| `122_doctor_ipa_appex_itms_preflight_integration` | `doctor-preflight` | PASS | 2613 | ok=false run=2 errors=3 warnings=0 |
| `123_aab_protobuf_manifest_and_bundle_config_full` | `android-aab-protobuf` | PASS | 2816 | pkg=Some("com.example.shop") vc=Some(812) valid=true errs=0 warns=0 mods=1 abis=2 |
| `124_aab_protobuf_debuggable_and_exported_preflight_blockers` | `android-aab-protobuf` | PASS | 1652 | pkg=Some("com.example.broken") vc=Some(99) valid=false errs=3 warns=2 mods=1 abis=1 |
| `125_aab_bundle_config_split_dimensions_and_negate` | `android-aab-protobuf` | PASS | 68 | bt=Some("1.18.0") abi=true density=false lang=false dims=4 |
| `126_aab_protobuf_wire_types_varint_fixed_zigzag_roundtrip` | `android-aab-protobuf` | PASS | 31 | wire_fields=7 resid_vc=Some(777) |
| `127_aab_protobuf_corrupt_varint_and_depth_limit_rejected` | `android-aab-protobuf` | PASS | 34 | adversarial_rejected=5/5 |
| `128_aab_protobuf_multi_module_dynamic_features` | `android-aab-protobuf` | PASS | 2927 | pkg=Some("com.example.superapp") vc=Some(1200) valid=true errs=0 warns=0 mods=3 abis=2 |
| `129_doctor_aab_protobuf_debuggable_release_blocker` | `doctor-preflight` | PASS | 2708 | ok=false run=1 errors=2 warnings=0 |
| `130_macho_64bit_thin_load_commands_full` | `macho-dsym` | PASS | 82 | kind=Thin slices=1 uuids=1 |
| `131_macho_fat_universal_arm64_x86_64_uuids` | `macho-dsym` | PASS | 71 | kind=Fat slices=2 uuids=2 |
| `132_dsym_verify_ipa_universal_full_match` | `macho-dsym` | PASS | 1139 | valid=true ready=true slices=3/3 errs=0 warns=0 |
| `133_dsym_verify_detects_stale_uuid_mismatch` | `macho-dsym` | PASS | 548 | valid=false ready=false slices=0/1 errs=1 warns=0 |
| `134_dsym_verify_detects_missing_arch_slice_and_missing_dsym` | `macho-dsym` | PASS | 810 | valid=false ready=false slices=1/3 errs=2 warns=0 |
| `135_macho_malformed_and_truncated_headers_rejected` | `macho-dsym` | PASS | 20 | malformed_macho_rejected=5/5 |
| `136_macho_encrypted_fairplay_and_missing_codesig_warning` | `macho-dsym` | PASS | 514 | valid=true ready=true slices=1/1 errs=0 warns=2 |
| `137_deliver_diff_plan_skips_unchanged_sha256_screenshots` | `store-diff-sync` | PASS | 533 | plat=ios loc=+1/~1/=1 shots=+1/=2 /-1 saved=104B |
| `138_supply_diff_plan_skips_unchanged_android_listings_and_images` | `store-diff-sync` | PASS | 280 | plat=android loc=+1/~1/=1 shots=+1/=1 /-0 saved=47B |
| `139_deliver_incremental_sync_live_http_mock` | `stateful-http-upload` | PASS | 3821 | plat=ios muts=5 up=1 skip=1 del=1 retries=0 http=8 |
| `140_supply_incremental_sync_live_http_mock` | `stateful-http-upload` | PASS | 2546 | plat=android muts=3 up=1 skip=1 del=0 retries=0 http=6 |
| `141_deliver_sync_noop_zero_uploads_when_in_sync` | `stateful-http-upload` | PASS | 1276 | plat=ios muts=0 up=0 skip=1 del=0 retries=0 http=2 |
| `142_supply_sync_retry_on_429_and_stale_delete` | `stateful-http-upload` | PASS | 6293 | plat=android muts=3 up=1 skip=0 del=1 retries=1 http=7 |
| `143_semver_conventional_commits_major_minor_patch_matrix` | `release-automation` | PASS | 152 | semver_cases=5/5 |
| `144_semver_prerelease_rc_and_grouped_markdown_changelog` | `release-automation` | PASS | 127 | semver_cases=2/2 |
| `145_github_release_payload_and_live_http_publish_with_assets` | `stateful-http-upload` | PASS | 1948 | github id=1001 upsert=false assets=2 retries=1 |
| `146_gitlab_release_payload_and_live_http_publish` | `stateful-http-upload` | PASS | 1321 | gitlab tag=v4.0.0 links=2 retries=1 |
| `147_github_release_upsert_existing_tag_and_redaction` | `stateful-http-upload` | PASS | 1526 | github id=505 upsert=true assets=0 retries=0 |
| `148_fastfile_release_pipeline_set_github_release_and_dsym` | `dsl` | PASS | 303 | steps=["changelog_from_git_commits", "upload_symbols_to_crashlytics", "deliver", "set_github_release"] |
| `149_e2e_ios_release_ipa_dsym_deliver_diff_github_release` | `e2e-release` | PASS | 8180 | ipa+dsym(2/2) -> deliver(up=1,skip=1) -> gh_release(v2.3.0,assets=1) |
| `150_e2e_android_release_aab_pb_supply_diff_gitlab_release` | `e2e-release` | PASS | 8355 | aab_pb(vc=230) -> supply(up=1,skip=1) -> gl_release(v2.3.0) |
| `151_e2e_cross_platform_dual_store_sync_and_release_notes` | `e2e-release` | PASS | 8328 | ipa+dsym(1/1) -> aab_pb(vc=500) -> deliver(up=0,skip=1) -> supply(up=0,skip=1) -> gh_release(v5.0.0,assets=1) |
| `152_doctor_dsym_and_aab_protobuf_combined_preflight` | `doctor-preflight` | PASS | 2948 | ok=false run=3 errors=2 warnings=0 |
| `153_asc_phased_release_lifecycle_active_pause_resume_complete` | `asc-release-lifecycle` | PASS | 66049 | phased(ACTIVE->PAUSED->ACTIVE->COMPLETE,invalid_pause_409=true) |
| `154_asc_phased_release_delete_and_retry_429` | `asc-release-lifecycle` | PASS | 2067 | phased_delete(patch_retries=1,del_retries=0,post_del_404=true) |
| `155_asc_age_rating_declaration_validation_and_live_patch` | `asc-release-lifecycle` | PASS | 829 | age_rating(tier=12+,invalid_caught=true) |
| `156_asc_encryption_declaration_and_build_attachment` | `asc-release-lifecycle` | PASS | 1056 | encryption(id=enc-decl-1,state=EXEMPT,build=build-9042) |
| `157_asc_review_submission_poll_to_complete` | `asc-release-lifecycle` | PASS | 82523 | review(final=COMPLETE,polls=3,issues=0,history=4) |
| `158_asc_review_submission_unresolved_issues_rejection` | `asc-release-lifecycle` | PASS | 1794 | review(final=UNRESOLVED_ISSUES,polls=2,issues=1,history=4) |
| `159_asc_review_submission_cancel_and_503_retry` | `asc-release-lifecycle` | PASS | 2977 | review_cancel(state=CANCELED,retries=1) |
| `160_asc_release_ios_blocked_by_release_gate_zero_mutations` | `release-gate` | PASS | 156 | ios_gate_blocked(reasons=3,http_calls=0) |
| `161_play_internal_app_sharing_aab_upload_live_mock` | `play-governance` | PASS | 653 | internal_sharing(Bundle,bytes=43,retries=0) |
| `162_play_internal_app_sharing_apk_upload_429_retry` | `play-governance` | PASS | 883 | internal_sharing(Apk,bytes=36,retries=1) |
| `163_play_country_availability_matrix_validation_pass` | `play-governance` | PASS | 1496 | country_matrix(valid=true,approved=4,issues=0,committed=true) |
| `164_play_country_availability_blocks_unavailable_and_invalid_codes` | `play-governance` | PASS | 754 | country_matrix(valid=false,approved=1,issues=4,committed=false) |
| `165_play_release_gate_blocks_production_on_anr_and_crash_free` | `release-gate` | PASS | 236 | play_gate(blocked=true,committed=false,http_calls=0) |
| `166_play_release_gate_passes_and_commits_country_targeted_rollout` | `release-gate` | PASS | 1345 | play_gate(blocked=false,committed=true,http_calls=4) |
| `167_audit_deps_swiftpm_package_resolved_v1_v2_v3` | `supply-chain-audit` | PASS | 167 | audit_deps(deps=3,errors=0,unpinned=0,lic_viol=0,dups=0,passed=true) |
| `168_audit_deps_swiftpm_detects_branch_unpinned_and_http_url` | `supply-chain-audit` | PASS | 169 | audit_deps(deps=3,errors=3,unpinned=3,lic_viol=0,dups=0,passed=false) |
| `169_audit_deps_cocoapods_podfile_lock_subspecs_and_checksums` | `supply-chain-audit` | PASS | 122 | audit_deps(deps=3,errors=0,unpinned=0,lic_viol=0,dups=0,passed=true) |
| `170_audit_deps_cocoapods_detects_external_git_branch_and_path` | `supply-chain-audit` | PASS | 148 | audit_deps(deps=2,errors=2,unpinned=2,lic_viol=0,dups=0,passed=false) |
| `171_audit_deps_gradle_libs_versions_toml_catalog_and_dynamic` | `supply-chain-audit` | PASS | 221 | audit_deps(deps=3,errors=3,unpinned=3,lic_viol=0,dups=0,passed=false) |
| `172_audit_deps_gradle_lockfile_conflicting_duplicate_versions` | `supply-chain-audit` | PASS | 111 | audit_deps(deps=3,errors=1,unpinned=0,lic_viol=0,dups=1,passed=false) |
| `173_audit_deps_license_policy_blocks_gpl_agpl_copyleft` | `supply-chain-audit` | PASS | 166 | audit_deps(deps=4,errors=1,unpinned=0,lic_viol=1,dups=0,passed=false) |
| `174_audit_deps_malformed_lockfiles_rejected_cleanly` | `supply-chain-audit` | PASS | 21 | malformed_lockfiles_rejected=5/5 |
| `175_sbom_cyclonedx_1_5_ios_swiftpm_and_cocoapods_purls` | `cyclonedx-sbom` | PASS | 636 | cyclonedx_1_5(components=5,edges=6,valid=true) |
| `176_sbom_cyclonedx_1_5_android_gradle_maven_purls` | `cyclonedx-sbom` | PASS | 523 | cyclonedx_1_5(components=4,edges=4,valid=true) |
| `177_sbom_cyclonedx_1_5_cross_platform_byte_for_byte_determinism` | `cyclonedx-sbom` | PASS | 1772 | cyclonedx_1_5(components=10,edges=11,valid=true) |
| `178_sbom_cyclonedx_1_5_validator_catches_invalid_schema_and_purls` | `cyclonedx-sbom` | PASS | 235 | invalid_sboms_caught=4/4 |
| `179_fastfile_enterprise_release_governance_actions` | `dsl` | PASS | 246 | steps=["audit_deps", "generate_sbom", "phased_release", "internal_app_sharing", "submit_for_review"] |
| `180_e2e_ios_governed_release_audit_sbom_gate_phased_review` | `e2e-governance` | PASS | 4401 | audit(deps=4,lic_viol=0) -> sbom(1.5,comps=4) -> ios_released(ACTIVE,COMPLETE) |
| `181_e2e_android_governed_release_audit_sbom_gate_sharing_country` | `e2e-governance` | PASS | 2844 | audit(deps=6,lic_viol=0) -> sbom(1.5,comps=4) -> android_released(IAS+country+commit) |
| `182_e2e_release_governance_blocks_gpl_violation_and_crash_gate` | `e2e-governance` | PASS | 874 | audit(deps=4,lic_viol=1) -> sbom(1.5,comps=4) -> ios_blocked(http=0) -> android_blocked(http=0) |
| `183_xcarchive_valid_app_widget_notif_share_dsym_privacy` | `xcarchive` | PASS | 2291 | valid=true exts=3 watch=0 dsyms=4 errs=0 |
| `184_xcarchive_appex_bundle_id_prefix_violation` | `xcarchive` | PASS | 897 | valid=false exts=2 watch=0 dsyms=3 errs=2 |
| `185_xcarchive_appex_version_and_min_os_mismatch` | `xcarchive` | PASS | 600 | valid=false exts=1 watch=0 dsyms=2 errs=3 |
| `186_xcarchive_appex_invalid_extension_point_and_missing_privacy` | `xcarchive` | PASS | 479 | valid=false exts=2 watch=0 dsyms=3 errs=4 |
| `187_xcarchive_appex_dsym_uuid_mismatch_and_missing` | `xcarchive` | PASS | 673 | valid=false exts=2 watch=0 dsyms=2 errs=2 |
| `188_xcarchive_app_clip_and_watch_companion_validation` | `xcarchive` | PASS | 652 | valid=true exts=1 watch=1 dsyms=3 errs=0 |
| `189_xcarchive_entitlements_and_root_info_plist_mismatch` | `xcarchive` | PASS | 238 | valid=false exts=0 watch=0 dsyms=1 errs=4 |
| `190_xcarchive_binary_bplist00_and_fat_macho_slices` | `xcarchive` | PASS | 1321 | valid=true exts=1 watch=0 dsyms=2 errs=0 |
| `191_xcarchive_malformed_and_missing_root_rejected` | `xcarchive` | PASS | 19 | rejected cleanly: archive error: xcarchive missing top-level Info.plist |
| `192_storekit_valid_consumables_subscriptions_offers_locales` | `storekit-audit` | PASS | 618 | valid=true products=2 groups=1 subs=2 offers=3 errs=0 |
| `193_storekit_duplicate_product_ids_and_broken_group_integrity` | `storekit-audit` | PASS | 119 | valid=false products=1 groups=1 subs=1 offers=0 errs=4 |
| `194_storekit_overlapping_intro_and_promotional_offer_windows` | `storekit-audit` | PASS | 182 | valid=false products=0 groups=1 subs=1 offers=3 errs=2 |
| `195_storekit_currency_inconsistency_and_invalid_offer_prices` | `storekit-audit` | PASS | 212 | valid=false products=2 groups=1 subs=1 offers=2 errs=3 |
| `196_storekit_missing_required_and_empty_localizations` | `storekit-audit` | PASS | 71 | valid=false products=1 groups=0 subs=0 offers=0 errs=4 |
| `197_storekit_malformed_json_rejected_cleanly` | `storekit-audit` | PASS | 12 | rejected malformed storekit: storekit error: invalid .storekit JSON: expected value at line 1 column 41 |
| `198_aab_pfd_valid_multi_module_install_on_demand_conditional` | `aab-feature-delivery` | PASS | 5870 | valid=true mods=4 base=6712B install=11605B on_demand=8777B errs=0 warns=0 |
| `199_aab_pfd_base_exceeds_size_budget_rejected` | `aab-feature-delivery` | PASS | 1442 | valid=false mods=1 base=7716B install=7716B on_demand=0B errs=1 warns=0 |
| `200_aab_pfd_install_time_total_exceeds_budget_while_on_demand_exempt` | `aab-feature-delivery` | PASS | 4924 | valid=false mods=3 base=5545B install=10935B on_demand=20387B errs=1 warns=0 |
| `201_aab_pfd_delivery_conflicts_split_mismatch_and_uses_split` | `aab-feature-delivery` | PASS | 1435 | valid=false mods=4 base=1566B install=3578B on_demand=0B errs=6 warns=0 |
| `202_aab_pfd_abi_density_language_splits_and_64bit_requirement` | `aab-feature-delivery` | PASS | 825 | valid=false mods=1 base=3634B install=3634B on_demand=0B errs=4 warns=1 |
| `203_aab_pfd_malformed_module_manifest_and_zip_bomb_rejected` | `aab-feature-delivery` | PASS | 360 | rejected cleanly: archive error: protobuf varint overflows 64 bits |
| `204_ci_gen_github_actions_cross_platform_match_and_keystore` | `ci-gen` | PASS | 908 | provider=GitHub file=.github/workflows/mobile-ci.yml lanes=5 secrets=11 pinned=5 |
| `205_ci_gen_gitlab_ci_ios_and_android_stages_caches_artifacts` | `ci-gen` | PASS | 548 | provider=GitLab file=.gitlab-ci.yml lanes=5 secrets=11 pinned=2 |
| `206_ci_gen_bitrise_workflows_pinned_steps_and_triggers` | `ci-gen` | PASS | 575 | provider=Bitrise file=bitrise.yml lanes=5 secrets=11 pinned=5 |
| `207_ci_gen_strict_shell_quoting_adversarial_lane_and_branch` | `ci-gen` | PASS | 191 | provider=GitHub file=.github/workflows/mobile-ci.yml lanes=1 secrets=0 pinned=3 |
| `208_ci_gen_ios_only_test_lane_minimal_secrets` | `ci-gen` | PASS | 190 | provider=GitHub file=.github/workflows/mobile-ci.yml lanes=1 secrets=0 pinned=4 |
| `209_ci_gen_fastfile_dsl_pass10_actions` | `dsl` | PASS | 110 | steps=["xcarchive_inspect", "storekit_validate", "aab_validate", "generate_ci"] |
| `210_e2e_ios_preupload_xcarchive_storekit_and_github_ci_gen` | `e2e-preupload` | PASS | 1415 | xcarchive(valid,exts=1) -> storekit(valid,subs=2) -> ci_gen(GitHub,ok) |
| `211_e2e_android_preupload_pfd_aab_and_gitlab_bitrise_ci_gen` | `e2e-preupload` | PASS | 2714 | aab(valid,mods=3) -> ci_gen(GitLab,ok) -> ci_gen(Bitrise,ok) |
| `212_e2e_preupload_blocks_broken_appex_overlap_storekit_and_oversize_aab` | `e2e-preupload` | PASS | 1594 | xcarchive(blocked,errs=6) -> storekit(blocked,errs=1) -> aab(blocked,errs=2) |
| `213_provisioning_cms_appstore_valid_xcarchive_cross_check` | `provisioning-matrix` | PASS | 958 | valid=true channel=app-store strict_der=true certs=1 devices=0 errs=0 warns=0 |
| `214_provisioning_cms_adhoc_valid_devices_and_thumbprints` | `provisioning-matrix` | PASS | 658 | valid=true channel=ad-hoc strict_der=true certs=1 devices=3 errs=0 warns=0 |
| `215_provisioning_cms_development_valid_wildcard_and_devices` | `provisioning-matrix` | PASS | 638 | valid=true channel=development strict_der=true certs=1 devices=1 errs=0 warns=0 |
| `216_provisioning_cms_enterprise_provisions_all_devices` | `provisioning-matrix` | PASS | 640 | valid=true channel=enterprise strict_der=true certs=1 devices=0 errs=0 warns=0 |
| `217_provisioning_rejects_expired_profile_and_expired_cert` | `provisioning-matrix` | PASS | 611 | valid=false channel=app-store strict_der=true certs=1 devices=0 errs=2 warns=0 |
| `218_provisioning_rejects_get_task_allow_and_dev_aps_on_appstore` | `provisioning-matrix` | PASS | 929 | valid=false channel=development strict_der=true certs=1 devices=1 errs=5 warns=2 |
| `219_provisioning_rejects_missing_push_associated_domains_keychain` | `provisioning-matrix` | PASS | 732 | valid=false channel=app-store strict_der=true certs=1 devices=0 errs=4 warns=0 |
| `220_provisioning_rejects_wildcard_and_bundle_id_team_mismatch` | `provisioning-matrix` | PASS | 735 | valid=false channel=app-store strict_der=true certs=1 devices=0 errs=4 warns=0 |
| `221_provisioning_rejects_missing_device_udid_and_wrong_channel` | `provisioning-matrix` | PASS | 659 | valid=false channel=ad-hoc strict_der=true certs=1 devices=1 errs=2 warns=0 |
| `222_provisioning_malformed_cms_and_corrupt_cert_rejected_cleanly` | `provisioning-matrix` | PASS | 69 | malformed_mobileprovision_rejected=4/4 |
| `223_screenshots_ios_valid_multilocale_png_jpeg_and_icon` | `screenshot-preflight` | PASS | 179 | platform=ios valid=true assets=11/11 locales=3 errs=0 warns=0 |
| `224_screenshots_ios_rejects_rgba_and_trns_alpha_channels` | `screenshot-preflight` | PASS | 74 | platform=ios valid=false assets=0/4 locales=1 errs=4 warns=0 |
| `225_screenshots_ios_rejects_invalid_dimensions_and_slot_overflow` | `screenshot-preflight` | PASS | 113 | platform=ios valid=false assets=10/13 locales=2 errs=3 warns=0 |
| `226_screenshots_ios_rejects_missing_required_locales_and_slots` | `screenshot-preflight` | PASS | 54 | platform=ios valid=false assets=1/1 locales=1 errs=5 warns=0 |
| `227_screenshots_play_valid_multilocale_phone_tablet_feature_icon` | `screenshot-preflight` | PASS | 139 | platform=android valid=true assets=10/10 locales=2 errs=0 warns=0 |
| `228_screenshots_play_rejects_aspect_ratio_and_pixel_bounds` | `screenshot-preflight` | PASS | 62 | platform=android valid=false assets=0/3 locales=1 errs=3 warns=0 |
| `229_screenshots_play_rejects_bad_feature_graphic_and_icon` | `screenshot-preflight` | PASS | 44 | platform=android valid=false assets=0/2 locales=1 errs=4 warns=0 |
| `230_screenshots_play_rejects_missing_locales_min_count_and_slot_overflow` | `screenshot-preflight` | PASS | 115 | platform=android valid=false assets=9/10 locales=2 errs=5 warns=0 |
| `231_screenshots_jpeg_sof2_progressive_and_app_markers_parsed` | `screenshot-preflight` | PASS | 57 | platform=ios valid=true assets=3/3 locales=1 errs=0 warns=1 |
| `232_screenshots_malformed_corrupt_png_crc_and_truncated_jpeg_rejected` | `screenshot-preflight` | PASS | 64 | platform=ios valid=false assets=0/5 locales=1 errs=5 warns=0 |
| `233_train_full_lifecycle_1_5_20_50_100_hmac_signed_audit` | `release-train` | PASS | 7178 | state=COMPLETED pct=100.0% decisions=["PROMOTE", "PROMOTE", "PROMOTE", "PROMOTE", "PROMOTE"] audit=5/5 alg=hmac; tamper_detection=verified |
| `234_train_es256_ecdsa_signed_audit_trail_and_tamper_detection` | `release-train` | PASS | 58602 | state=ROLLING_OUT pct=20.0% decisions=["PROMOTE", "PROMOTE"] audit=2/2 alg=es256; tamper_detection=verified |
| `235_train_holds_on_insufficient_soak_hours_or_active_users` | `release-train` | PASS | 1786 | state=ROLLING_OUT pct=5.0% decisions=["PROMOTE", "HOLD", "HOLD"] audit=3/3 alg=hmac |
| `236_train_halts_on_crash_free_below_99_5_pct` | `release-train` | PASS | 1662 | state=HALTED pct=20.0% decisions=["PROMOTE", "PROMOTE", "HALT"] audit=3/3 alg=hmac |
| `237_train_halts_on_anr_rate_exceeding_0_47_pct` | `release-train` | PASS | 1146 | state=HALTED pct=5.0% decisions=["PROMOTE", "HALT"] audit=2/2 alg=hmac |
| `238_train_halts_on_cold_start_p95_regression_budget_exceeded` | `release-train` | PASS | 740 | state=HALTED pct=1.0% decisions=["HALT"] audit=1/1 alg=hmac |
| `239_train_rolls_back_on_severe_crash_or_anr_breach` | `release-train` | PASS | 1760 | state=ROLLED_BACK pct=0.0% decisions=["PROMOTE", "PROMOTE", "ROLLBACK"] audit=3/3 alg=hmac |
| `240_train_halted_noop_and_operator_resume_to_completion` | `release-train` | PASS | 2334 | state=COMPLETED pct=100.0% decisions=["HALT", "NO_OP", "RESUME", "PROMOTE", "PROMOTE"] audit=5/5 alg=hmac |
| `241_train_fail_closed_nan_missing_telemetry_and_invalid_policy` | `release-train` | PASS | 669 | state=HALTED pct=1.0% decisions=["HALT"] audit=1/1 alg=hmac |
| `242_pass11_fastfile_dsl_signing_screenshots_and_train_actions` | `dsl` | PASS | 154 | steps=["verify_mobileprovision", "preflight_screenshots", "train_evaluate"] |
| `243_e2e_ios_android_signing_screenshots_and_staged_train_promote` | `e2e-release-train` | PASS | 178323 | signing(valid=true channel=app-store strict_der=true certs=1 devices=0 errs=0 warns=0) -> ios_shots(platform=ios valid=true assets=6/6 locales=2 errs=0 warns=0) -> play_shots(platform=android valid=true assets=4/4 locales=1 errs=0 warns=0) -> train(state=COMPLETED pct=100.0% decisions=["PROMOTE", "PROMOTE", "PROMOTE", "PROMOTE", "PROMOTE"] audit=5/5 alg=es256; tamper_detection=verified) |
| `244_e2e_blocks_broken_signing_alpha_screenshots_and_halts_train` | `e2e-release-train` | PASS | 5284 | signing(valid=false channel=development strict_der=true certs=1 devices=0 errs=2 warns=1) -> ios_shots(platform=ios valid=false assets=0/1 locales=1 errs=1 warns=0) -> play_shots(platform=android valid=false assets=0/1 locales=1 errs=1 warns=0) -> train(state=HALTED pct=1.0% decisions=["HALT"] audit=1/1 alg=hmac; tamper_detection=verified) |

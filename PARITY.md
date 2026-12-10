# Parity Scoreboard — fastlane-rs

Upstream target: `fastlane/fastlane (Ruby)`

**Recorded Corpus Score:** `152/152` (100.0%) — Total eval time: `4743.51 ms`

| Case | Category | Status | Time (us) | Detail |
|---|---|---|---:|---|
| `01_ios_beta_lane` | `fastfile-dsl` | PASS | 643 | steps=["ensure_git_status_clean", "increment_build_number", "build_app", "upload_to_testflight"] |
| `02_android_release_lane` | `fastfile-dsl` | PASS | 195 | steps=["gradle", "upload_to_play_store"] |
| `03_ios_multi_lane_private_hooks` | `fastfile-dsl` | PASS | 420 | steps=["ensure_git_status_clean", "cocoapods", "match", "increment_build_number", "gym", "pilot", "slack"] |
| `04_env_interpolation_and_options` | `fastfile-dsl` | PASS | 414 | steps=["setup_ci", "build_app", "upload_to_testflight"] |
| `05_error_handler_recovery` | `execution-engine` | PASS | 280 | steps=["ensure_git_status_clean", "match", "UI.user_error!", "slack"] |
| `06_private_lane_direct_call_rejected` | `execution-engine` | PASS | 47 | rejected direct private_lane invocation |
| `07_appfile_matchfile_defaults` | `config-files` | PASS | 307 | steps=["match", "gym", "pilot"] |
| `08_default_platform_and_lanes_list` | `fastfile-dsl` | PASS | 209 | steps=["scan"] |
| `09_android_flavors_and_env_assign` | `fastfile-dsl` | PASS | 328 | steps=["increment_version_code", "gradle", "supply", "slack"] |
| `10_plist_increment_build_and_patch` | `plist-mutation` | PASS | 137 | build=Some("88")->Some("89"), version=Some("1.4.2")->Some("1.4.3") |
| `11_plist_explicit_version_and_xml_escape` | `plist-mutation` | PASS | 54 | build=Some("100")->Some("205"), version=Some("2.0.0")->Some("2.1.0-rc&1") |
| `12_plist_major_bump_two_part_version` | `plist-mutation` | PASS | 63 | build=Some("1.4.99")->Some("1.4.100"), version=Some("2.1")->Some("3.0.0") |
| `13_gradle_groovy_default_config_bump` | `gradle-mutation` | PASS | 69 | kts=false, code=Some(42)->Some(43), name=Some("1.2.3")->Some("1.2.4") |
| `14_gradle_kotlin_dsl_bump` | `gradle-mutation` | PASS | 43 | kts=true, code=Some(100)->Some(250), name=Some("2.4.0")->Some("2.5.0") |
| `15_asc_jwt_es256_claims_parity` | `protocol-auth` | PASS | 341 | alg=ES256, kid=2X9R4HXF34, aud=appstoreconnect-v1, sig_len=64 |
| `16_http_mock_testflight_upload` | `http-mock-oracle` | PASS | 2596 | 5 HTTP calls verified: [GET /v1/apps?filter[bundleId]=com.example.ios, GET /v1/builds?filter[app]=app-9001&filter[version]=43, PATCH /v1/betaBuildLocalizations/loc-en-US, POST /v1/betaGroups/grp-beta-testers/relationships/builds, POST /v1/betaAppReviewSubmissions] |
| `17_http_mock_google_play_upload` | `http-mock-oracle` | PASS | 1666 | 4 HTTP calls verified: [POST /androidpublisher/v3/applications/com.example.android/edits, POST /upload/androidpublisher/v3/applications/com.example.android/edits/edit-500/bundles?uploadType=media, PUT /androidpublisher/v3/applications/com.example.android/edits/edit-500/tracks/production, POST /androidpublisher/v3/applications/com.example.android/edits/edit-500:commit] |
| `18_jwt_es256_real_p8_sign_and_verify` | `crypto-auth` | PASS | 25684 | ES256 P-256 verified=true, sig_len=64, tamper_rejected=true |
| `19_jwt_rs256_service_account_oauth_exchange` | `crypto-auth` | PASS | 113866 | RS256 verified=true, sig_len=256, oauth_token=Bearer, tamper_rejected=true |
| `20_match_vault_pbkdf2_openssl_interop` | `match-vault` | PASS | 3265300 | kdf=pbkdf2_sha256, salt=0102030405060708, interop=live-openssl-bidirectional |
| `21_match_vault_legacy_evp_md5_openssl_interop` | `match-vault` | PASS | 469949 | kdf=evp_bytes_to_key_md5, salt=aabbccddeeff0011, interop=live-openssl-bidirectional |
| `22_mobileprovision_cms_development_profile` | `provisioning-profile` | PASS | 250 | uuid=A1B2C3D4-E5F6-4789-ABCD-0123456789AB, type=Development, devices=2, entitlements=4 |
| `23_mobileprovision_cms_appstore_profile` | `provisioning-profile` | PASS | 162 | uuid=11112222-3333-4444-5555-666677778888, type=AppStore, devices=0, entitlements=4 |
| `24_deliver_ios_metadata_valid` | `store-metadata` | PASS | 103 | platform=ios, valid=true, locales=2, errors=0, warnings=0 |
| `25_deliver_ios_metadata_limit_violations` | `store-metadata` | PASS | 59 | platform=ios, valid=false, locales=1, errors=6, warnings=0 |
| `26_supply_android_metadata_valid` | `store-metadata` | PASS | 62 | platform=android, valid=true, locales=2, errors=0, warnings=0 |
| `27_supply_android_metadata_limit_violations` | `store-metadata` | PASS | 44 | platform=android, valid=false, locales=1, errors=4, warnings=0 |
| `28_build_log_xcodebuild_to_junit` | `build-log` | PASS | 135 | tool=Xcodebuild, errors=1, warnings=1, tests=3 (failed=1, skipped=1) |
| `29_build_log_gradle_to_junit` | `build-log` | PASS | 84 | tool=Gradle, errors=1, warnings=1, tests=3 (failed=1, skipped=1) |
| `30_deliverfile_gymfile_appfile_overrides` | `config-files` | PASS | 435 | steps=["gym", "deliver"] |
| `31_dotenv_flavor_precedence` | `config-files` | PASS | 123 | flavors=["staging", "ci"], checked=9 keys |
| `32_stateful_http_chunked_testflight_upload` | `stateful-http-upload` | PASS | 57577 | chunks=4, bytes=210, http_calls=11, build_id=build-4, sha256=a1189fb092e4.. |
| `33_stateful_http_google_play_staged_rollout` | `stateful-http-upload` | PASS | 78900 | oauth+4 Play calls verified, edit=edit-1, vc=250, committed=true |
| `34_ipa_inspect_bplist00_mobileprovision_macho` | `binary-inspector` | PASS | 1274 | format=Binary, bundle=Some("com.example.rocket"), macho=Some("fat") ["arm64", "x86_64"], profile=true |
| `35_ipa_inspect_xml_plist_thin_arm64` | `binary-inspector` | PASS | 880 | format=Xml, bundle=Some("com.example.shop"), macho=Some("thin") ["arm64"], profile=true |
| `36_aab_inspect_proto_manifest_signing` | `binary-inspector` | PASS | 647 | kind=Aab, manifest=Protobuf, pkg=Some("com.example.android.prod"), vc=Some(842), signed=true, abis=["arm64-v8a", "armeabi-v7a"] |
| `37_apk_inspect_axml_manifest_v2_signing` | `binary-inspector` | PASS | 727 | kind=Apk, manifest=BinaryAxml, pkg=Some("com.example.android.legacy"), vc=Some(205), signed=true, abis=["arm64-v8a", "x86_64"] |
| `38_archive_zip_bomb_and_traversal_rejected` | `archive-security` | PASS | 60602 | traversal_rejected=true, zip_bomb_rejected=true, corrupt_rejected=true |
| `39_testflight_external_groups_pagination_whatsnew_expire` | `stateful-http-upload` | PASS | 4860 | groups=["grp-qa", "grp-vip"], locales=["en-US", "fr-FR", "ja-JP"], expired=["bld-308"], pages=6, retries=0 |
| `40_testflight_429_retry_after_and_503_recovery` | `stateful-http-upload` | PASS | 4374 | groups=["grp-ext-1"], locales=["en-US"], expired=["bld-411"], pages=2, retries=3 |
| `41_google_play_track_promotion_and_staged_rollout` | `stateful-http-upload` | PASS | 5293 | statuses=["draft", "inProgress", "inProgress", "completed"], http_retries=0, conflict_retries=0 |
| `42_google_play_409_and_429_retry_recovery` | `stateful-http-upload` | PASS | 3626 | statuses=["inProgress"], http_retries=1, conflict_retries=1 |
| `43_fastfile_before_each_after_each_shared_values` | `fastfile-dsl` | PASS | 704 | steps=["ensure_git_status_clean", "UI.message", "UI.message", "increment_build_number", "UI.message", "gym", "UI.success", "UI.message", "slack"] |
| `44_fastfile_import_confinement_and_cycle_detection` | `fastfile-dsl` | PASS | 422 | steps=["match", "gym", "pilot"], cycle_rejected=true, escape_rejected=true |
| `45_build_cmd_gym_scan_xcodebuild_argv` | `build-tooling` | PASS | 59 | gym -> xcodebuild (18 args); scan -> xcodebuild (18 args) |
| `46_build_cmd_gradle_gradlew_argv` | `build-tooling` | PASS | 27 | gradle -> ./gradlew (9 args) |
| `47_cobertura_and_junit_aggregation` | `build-log` | PASS | 100 | junit=3/5 passed (fail=1, skip=1), cobertura=4/5 lines (80.00%) |
| `48_pbxproj_increment_version_and_build_preserves_comments` | `pbxproj-mutation` | PASS | 579 | changes=4 |
| `49_pbxproj_update_app_id_and_code_signing_settings` | `pbxproj-mutation` | PASS | 570 | changes=5 |
| `50_x509_cert_parse_der_pem_fingerprints` | `x509-signing` | PASS | 39265 | v3 serial=01A2B3C4D5E6 OU=Some("TEAM123456") sha1=072eec9921.. (openssl-x509=verified) |
| `51_signing_verify_valid_appstore_and_wildcard_bundle` | `x509-signing` | PASS | 413 | valid=true matched=true codes=[] |
| `52_signing_verify_expired_cert_and_profile_rejected` | `x509-signing` | PASS | 470 | valid=false matched=true codes=["cert_expired", "profile_expired"] |
| `53_signing_verify_team_mismatch_and_cert_not_in_profile` | `x509-signing` | PASS | 384 | valid=false matched=false codes=["certificate_not_in_profile", "team_id_mismatch", "expected_team_id_mismatch", "bundle_id_mismatch"] |
| `54_signing_verify_entitlement_and_profile_type_mismatch` | `x509-signing` | PASS | 350 | valid=false matched=true codes=["cert_profile_type_mismatch", "entitlement_get_task_allow_invalid", "entitlement_aps_mismatch"] |
| `55_deliver_preflight_valid_screenshots_and_html_preview` | `deliver-preflight` | PASS | 122 | platform=ios valid=true meta_err=0 shot_err=0 html=2030B |
| `56_deliver_preflight_png_alpha_and_bad_dimensions_rejected` | `deliver-preflight` | PASS | 94 | platform=ios valid=false meta_err=0 shot_err=4 html=2560B |
| `57_deliver_html_preview_xss_escaping_and_url_safety` | `deliver-preflight` | PASS | 66 | platform=ios valid=false meta_err=1 shot_err=0 html=1607B |
| `58_supply_android_screenshots_and_feature_graphic_validation` | `deliver-preflight` | PASS | 100 | platform=android valid=false meta_err=0 shot_err=2 html=2447B |
| `59_ci_changelog_from_git_commits_and_merge_filtering` | `ci-helpers` | PASS | 278 | excl_lines=2 incl_lines=3 only_lines=1 fl_changelog_matched=true |
| `60_fastfile_lane_return_values_and_is_ci_providers` | `ci-helpers` | PASS | 243 | ci_cases=4 return_value=ios-3.1.0 |
| `61_slack_block_kit_live_webhook_and_secret_redaction` | `ci-helpers` | PASS | 912 | http_posts=1 blocks=4 secrets_scrubbed=true |
| `62_global_secret_redaction_trace_and_errors` | `security-audit` | PASS | 304 | error_handler=true leaked_count=0 markers_present=true |
| `63_privacy_manifest_valid_xml_and_bplist00` | `privacy-manifest` | PASS | 374 | valid=true apis=5 issues=0 bplist00_checked=true |
| `64_privacy_manifest_invalid_reason_codes_rejected` | `privacy-manifest` | PASS | 199 | valid=false apis=3 issues=4 bplist00_checked=true |
| `65_privacy_manifest_embedded_in_ipa_and_frameworks` | `privacy-manifest` | PASS | 578 | manifests=2 valid=false issues=2 |
| `66_export_options_plist_parse_and_generate_roundtrip` | `export-options` | PASS | 566 | export_options_cases=4 ok=true |
| `67_export_options_plist_invalid_method_and_manual_signing_errors` | `export-options` | PASS | 36 | export_options_cases=1 ok=true |
| `68_apk_manifest_mf_valid_sha256_integrity` | `apk-integrity` | PASS | 1307 | valid=true verified=4 tampered=0 unsigned=0 missing=0 |
| `69_apk_manifest_mf_tampered_dex_and_unsigned_entry_detected` | `apk-integrity` | PASS | 1086 | valid=false verified=2 tampered=1 unsigned=1 missing=0 |
| `70_aab_manifest_mf_integrity_verification` | `apk-integrity` | PASS | 1259 | valid=true verified=4 tampered=0 unsigned=0 missing=0 |
| `71_gradle_signing_configs_and_sdk_parse_groovy_kts` | `gradle-mutation` | PASS | 88 | gradle_config mode=parse cases=2 ok=true |
| `72_gradle_update_app_id_sdks_and_signing_config` | `gradle-mutation` | PASS | 111 | gradle_config mode=update cases=2 ok=true |
| `73_google_play_proguard_mapping_upload_live_http` | `stateful-http-upload` | PASS | 1467 | vc=612 deob_types=["proguard"] retries=0 calls=5 |
| `74_scanfile_supplyfile_snapfile_pluginfile_parsing` | `config-files` | PASS | 217 | scan_scheme=Some("MyAppTests") supply_track=Some("beta") snap_devices=3 plugins=3 |
| `75_config_precedence_cli_over_toolfile_over_appfile` | `config-files` | PASS | 345 | steps=5 precedence_ok=true |
| `76_doctor_preflight_healthy_ios_and_android_project` | `doctor-preflight` | PASS | 4301 | ok=true run=10 errors=0 warnings=0 |
| `77_doctor_preflight_catches_real_rejection_causes` | `doctor-preflight` | PASS | 4285 | ok=false run=8 errors=14 warnings=1 |
| `78_ci_annotations_github_gitlab_bitrise_circleci` | `ci-helpers` | PASS | 497 | providers=4 annotations=2 leaked=0 |
| `79_ipa_inspect_reports_embedded_privacy_manifests` | `binary-inspector` | PASS | 1001 | format=Binary, bundle=Some("com.example.wallet"), macho=Some("thin") ["arm64"], profile=false |
| `80_apk_manifest_mf_sha1_legacy_and_missing_entry_detected` | `apk-integrity` | PASS | 848 | valid=false verified=2 tampered=0 unsigned=0 missing=1 |
| `81_google_play_native_symbols_and_proguard_retry_recovery` | `stateful-http-upload` | PASS | 2000 | vc=880 deob_types=["proguard", "nativeCode"] retries=1 calls=7 |
| `82_doctor_cli_json_and_annotations_redaction_audit` | `security-audit` | PASS | 1010 | ok=false run=2 errors=2 warnings=0 |
| `83_coverage_lcov_parse_and_gate_pass` | `coverage-gate` | PASS | 248 | passed=true line=9000 branch=7500 fn=10000 files=2 violations=0 |
| `84_coverage_lcov_threshold_failure_and_annotations` | `coverage-gate` | PASS | 308 | passed=false line=6250 branch=5000 fn=6666 files=2 violations=5 |
| `85_coverage_cobertura_per_file_and_methods` | `coverage-gate` | PASS | 128 | passed=true line=8000 branch=7500 fn=5000 files=1 violations=0 |
| `86_coverage_jacoco_xml_android_kotlin` | `coverage-gate` | PASS | 145 | passed=true line=8500 branch=8750 fn=8750 files=2 violations=0 |
| `87_coverage_multi_format_merge_lcov_cobertura_jacoco` | `coverage-gate` | PASS | 85 | passed=true line=8000 branch=10000 fn=10000 files=3 violations=0 |
| `88_appicon_valid_ios_marketing_and_multi_size` | `ios-preflight` | PASS | 75 | valid=true slots=4 mkt1024=true errors=0 warnings=0 |
| `89_appicon_valid_xcode14_single_universal_1024` | `ios-preflight` | PASS | 26 | valid=true slots=1 mkt1024=true errors=0 warnings=0 |
| `90_appicon_rejects_alpha_channel_and_bad_dimensions` | `ios-preflight` | PASS | 57 | valid=false slots=3 mkt1024=true errors=3 warnings=1 |
| `91_appicon_missing_marketing_icon_rejected` | `ios-preflight` | PASS | 38 | valid=false slots=2 mkt1024=false errors=1 warnings=0 |
| `92_entitlements_valid_against_appstore_profile` | `ios-preflight` | PASS | 245 | valid=true keys=4 errors=0 warnings=0 |
| `93_entitlements_itms_90046_aps_and_app_group_mismatch` | `ios-preflight` | PASS | 117 | valid=false keys=4 errors=5 warnings=0 |
| `94_entitlements_itms_90163_associated_domains_and_keychain` | `ios-preflight` | PASS | 113 | valid=false keys=2 errors=3 warnings=0 |
| `95_google_play_rollout_halt_resume_complete_lifecycle` | `stateful-http-upload` | PASS | 3069 | steps=[halt->halted,resume->inProgress,complete->completed] conflicts=0 http_retries=0 |
| `96_google_play_rollout_invalid_transitions_and_409_recovery` | `stateful-http-upload` | PASS | 4401 | steps=[resume:rejected,halt->halted,resume:rejected,complete->completed,halt:rejected] conflicts=1 http_retries=1 |
| `97_google_play_inapp_products_batch_sync_live_http` | `stateful-http-upload` | PASS | 2497 | created=["coins_pack_500"] updated=["remove_ads"] unchanged=["pro_lifetime"] retries=1 |
| `98_google_play_inapp_products_validation_errors` | `stateful-http-upload` | PASS | 122 | valid=false products=3 errors=10 warnings=2 |
| `99_fastfile_migrate_analyzer_real_world_ios_android` | `migration-analyzer` | PASS | 596 | clean=true lanes=3 compat=9230 native=11 supported=0 sh=1 unsup=1 |
| `100_fastfile_migrate_analyzer_fallback_ruby_constructs` | `migration-analyzer` | PASS | 339 | clean=false lanes=1 compat=8000 native=4 supported=0 sh=0 unsup=1 |
| `101_init_scaffolder_ios_android_cross_parse_verified` | `project-scaffolder` | PASS | 1557 | platforms=[ios:7,android:4,cross:8] total_files=19 |
| `102_doctor_preflight_appicon_and_entitlements_integration` | `doctor-preflight` | PASS | 2186 | ok=false run=4 errors=4 warnings=0 |
| `103_axml_utf8_release_ready_apk` | `android-axml` | PASS | 1010 | enc=Utf8 pkg=Some("com.example.shop.release") vc=Some(2045) debuggable=Some(false) perms=3 ready=true errs=0 warns=0 |
| `104_axml_utf16le_string_pool_unicode_manifest` | `android-axml` | PASS | 1195 | enc=Utf16Le pkg=Some("com.example.global.app") vc=Some(8801) debuggable=Some(false) perms=2 ready=true errs=0 warns=0 |
| `105_axml_rejects_debuggable_true_release_blocker` | `android-axml` | PASS | 744 | enc=Utf8 pkg=Some("com.example.debugleak") vc=Some(102) debuggable=Some(true) perms=1 ready=false errs=1 warns=0 |
| `106_axml_low_target_sdk_and_cleartext_warnings` | `android-axml` | PASS | 154 | enc=Utf16Le pkg=Some("com.example.legacy") vc=Some(77) debuggable=Some(false) perms=2 ready=true errs=0 warns=2 |
| `107_axml_malformed_and_deep_chunks_rejected` | `android-axml` | PASS | 136 | rejected_malformed_chunks=6/6 |
| `108_ipa_appex_valid_widget_and_notification_extension` | `ios-preflight` | PASS | 1455 | valid=true exts=2 itms=[] errs=0 warns=0 |
| `109_ipa_appex_itms_90473_and_90362_version_mismatch` | `ios-preflight` | PASS | 1051 | valid=false exts=2 itms=[ITMS-90473,ITMS-90362] errs=2 warns=0 |
| `110_ipa_appex_itms_90347_bundle_id_prefix_mismatch` | `ios-preflight` | PASS | 1413 | valid=false exts=2 itms=[ITMS-90347,ITMS-90347] errs=2 warns=0 |
| `111_ipa_itms_90683_missing_usage_descriptions` | `ios-preflight` | PASS | 3018 | valid=false exts=0 itms=[ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683,ITMS-90683] errs=6 warns=0 |
| `112_ipa_export_compliance_its_app_uses_non_exempt_encryption` | `ios-preflight` | PASS | 3760 | Missing(valid=true), Missing(valid=false), NonExemptMissingCode(valid=false), NonExemptWithCode(valid=true), InvalidType(valid=false) |
| `113_testflight_csv_rfc4180_quoting_dedup_and_groups` | `testflight-testers` | PASS | 254 | rows=6 valid=3 dups=1 invalid=2 |
| `114_testflight_csv_malformed_unterminated_quote_rejected` | `testflight-testers` | PASS | 66 | rejected_malformed_csv=3/3 |
| `115_testflight_bulk_sync_live_http_409_and_429_recovery` | `stateful-http-upload` | PASS | 104382 | created=2 exists=1 grp_upd=1 retries=3 http_reqs=13 |
| `116_testflight_bulk_sync_fail_on_invalid_and_missing_group` | `stateful-http-upload` | PASS | 18877 | expected_error_matched=true http_reqs=0 |
| `117_fastfile_call_graph_multi_platform_dot_and_json` | `call-graph` | PASS | 371 | lanes=5(pub=2,priv=3) edges=2 cycles=0 dead_priv=0 actions=7 |
| `118_fastfile_call_graph_cycle_detection` | `call-graph` | PASS | 326 | lanes=5(pub=2,priv=3) edges=5 cycles=2 dead_priv=0 actions=0 |
| `119_fastfile_call_graph_unreachable_dead_private_lanes` | `call-graph` | PASS | 214 | lanes=5(pub=1,priv=4) edges=2 cycles=0 dead_priv=2 actions=3 |
| `120_fastfile_call_graph_with_imported_fastfile` | `call-graph` | PASS | 189 | lanes=3(pub=1,priv=2) edges=1 cycles=0 dead_priv=1 actions=4 |
| `121_doctor_apk_axml_debuggable_release_blocker` | `doctor-preflight` | PASS | 375121 | ok=false run=2 errors=1 warnings=0 |
| `122_doctor_ipa_appex_itms_preflight_integration` | `doctor-preflight` | PASS | 2500 | ok=false run=2 errors=3 warnings=0 |
| `123_aab_protobuf_manifest_and_bundle_config_full` | `android-aab-protobuf` | PASS | 1788 | pkg=Some("com.example.shop") vc=Some(812) valid=true errs=0 warns=0 mods=1 abis=2 |
| `124_aab_protobuf_debuggable_and_exported_preflight_blockers` | `android-aab-protobuf` | PASS | 1193 | pkg=Some("com.example.broken") vc=Some(99) valid=false errs=3 warns=2 mods=1 abis=1 |
| `125_aab_bundle_config_split_dimensions_and_negate` | `android-aab-protobuf` | PASS | 37 | bt=Some("1.18.0") abi=true density=false lang=false dims=4 |
| `126_aab_protobuf_wire_types_varint_fixed_zigzag_roundtrip` | `android-aab-protobuf` | PASS | 19 | wire_fields=7 resid_vc=Some(777) |
| `127_aab_protobuf_corrupt_varint_and_depth_limit_rejected` | `android-aab-protobuf` | PASS | 18 | adversarial_rejected=5/5 |
| `128_aab_protobuf_multi_module_dynamic_features` | `android-aab-protobuf` | PASS | 2018 | pkg=Some("com.example.superapp") vc=Some(1200) valid=true errs=0 warns=0 mods=3 abis=2 |
| `129_doctor_aab_protobuf_debuggable_release_blocker` | `doctor-preflight` | PASS | 2732 | ok=false run=1 errors=2 warnings=0 |
| `130_macho_64bit_thin_load_commands_full` | `macho-dsym` | PASS | 48 | kind=Thin slices=1 uuids=1 |
| `131_macho_fat_universal_arm64_x86_64_uuids` | `macho-dsym` | PASS | 34 | kind=Fat slices=2 uuids=2 |
| `132_dsym_verify_ipa_universal_full_match` | `macho-dsym` | PASS | 1378 | valid=true ready=true slices=3/3 errs=0 warns=0 |
| `133_dsym_verify_detects_stale_uuid_mismatch` | `macho-dsym` | PASS | 528 | valid=false ready=false slices=0/1 errs=1 warns=0 |
| `134_dsym_verify_detects_missing_arch_slice_and_missing_dsym` | `macho-dsym` | PASS | 922 | valid=false ready=false slices=1/3 errs=2 warns=0 |
| `135_macho_malformed_and_truncated_headers_rejected` | `macho-dsym` | PASS | 23 | malformed_macho_rejected=5/5 |
| `136_macho_encrypted_fairplay_and_missing_codesig_warning` | `macho-dsym` | PASS | 475 | valid=true ready=true slices=1/1 errs=0 warns=2 |
| `137_deliver_diff_plan_skips_unchanged_sha256_screenshots` | `store-diff-sync` | PASS | 428 | plat=ios loc=+1/~1/=1 shots=+1/=2 /-1 saved=104B |
| `138_supply_diff_plan_skips_unchanged_android_listings_and_images` | `store-diff-sync` | PASS | 243 | plat=android loc=+1/~1/=1 shots=+1/=1 /-0 saved=47B |
| `139_deliver_incremental_sync_live_http_mock` | `stateful-http-upload` | PASS | 2734 | plat=ios muts=5 up=1 skip=1 del=1 retries=0 http=8 |
| `140_supply_incremental_sync_live_http_mock` | `stateful-http-upload` | PASS | 1819 | plat=android muts=3 up=1 skip=1 del=0 retries=0 http=6 |
| `141_deliver_sync_noop_zero_uploads_when_in_sync` | `stateful-http-upload` | PASS | 963 | plat=ios muts=0 up=0 skip=1 del=0 retries=0 http=2 |
| `142_supply_sync_retry_on_429_and_stale_delete` | `stateful-http-upload` | PASS | 2048 | plat=android muts=3 up=1 skip=0 del=1 retries=1 http=7 |
| `143_semver_conventional_commits_major_minor_patch_matrix` | `release-automation` | PASS | 113 | semver_cases=5/5 |
| `144_semver_prerelease_rc_and_grouped_markdown_changelog` | `release-automation` | PASS | 90 | semver_cases=2/2 |
| `145_github_release_payload_and_live_http_publish_with_assets` | `stateful-http-upload` | PASS | 1530 | github id=1001 upsert=false assets=2 retries=1 |
| `146_gitlab_release_payload_and_live_http_publish` | `stateful-http-upload` | PASS | 1183 | gitlab tag=v4.0.0 links=2 retries=1 |
| `147_github_release_upsert_existing_tag_and_redaction` | `stateful-http-upload` | PASS | 1263 | github id=505 upsert=true assets=0 retries=0 |
| `148_fastfile_release_pipeline_set_github_release_and_dsym` | `dsl` | PASS | 275 | steps=["changelog_from_git_commits", "upload_symbols_to_crashlytics", "deliver", "set_github_release"] |
| `149_e2e_ios_release_ipa_dsym_deliver_diff_github_release` | `e2e-release` | PASS | 4657 | ipa+dsym(2/2) -> deliver(up=1,skip=1) -> gh_release(v2.3.0,assets=1) |
| `150_e2e_android_release_aab_pb_supply_diff_gitlab_release` | `e2e-release` | PASS | 3644 | aab_pb(vc=230) -> supply(up=1,skip=1) -> gl_release(v2.3.0) |
| `151_e2e_cross_platform_dual_store_sync_and_release_notes` | `e2e-release` | PASS | 5731 | ipa+dsym(1/1) -> aab_pb(vc=500) -> deliver(up=0,skip=1) -> supply(up=0,skip=1) -> gh_release(v5.0.0,assets=1) |
| `152_doctor_dsym_and_aab_protobuf_combined_preflight` | `doctor-preflight` | PASS | 3125 | ok=false run=3 errors=2 warnings=0 |

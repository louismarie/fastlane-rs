#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod api;
pub mod apk_signature;
pub mod archive;
pub mod artifacts;
pub mod ast;
pub mod audit;
pub mod axml;
pub mod bplist;
pub mod build_cmd;
pub mod build_log;
pub mod call_graph;
pub mod ci_gen;
pub mod ci_helpers;
pub mod coverage;
pub mod crypto;
pub mod deeplinks;
pub mod deliver_preflight;
pub mod doctor;
pub mod dotenv;
pub mod engine;
pub mod error;
pub mod export_options;
pub mod gradle;
pub mod http;
pub mod ios_preflight;
pub mod l10n;
pub mod lexer;
pub mod macho;
pub mod match_vault;
pub mod metadata;
pub mod migrate;
pub mod parser;
pub mod pb;
pub mod pbxproj;
pub mod plist;
pub mod privacy_manifest;
pub mod provisioning;
pub mod redact;
pub mod release;
pub mod release_train;
pub mod retrace;
pub mod screenshots;
pub mod store_release;
pub mod store_sync;
pub mod storekit;
pub mod supply_chain;
pub mod testers;
pub mod x509;
pub mod xcarchive;
pub mod zip;

pub use api::{
    decode_jwt, start_stateful_asc_mock, start_stateful_asc_mock_with_config,
    start_stateful_gplay_mock, start_stateful_gplay_mock_with_config, validate_play_inapp_products,
    verify_es256_jwt, verify_rs256_jwt, AppStoreConnectClaims, AppStoreConnectClient,
    AppStoreConnectJwtConfig, AscMockConfig, AscMockSeedBuild, ChunkedTestFlightResult,
    ChunkedTestFlightUploadParams, DecodedJwt, DeobfuscationFileType, FullTestFlightReleaseParams,
    FullTestFlightReleaseResult, GooglePlayClient, GooglePlayServiceAccountJwt,
    GoogleServiceAccountJson, GplayMockConfig, JwtHeader, OAuthTokenResponse,
    PlayBinaryReleaseParams, PlayBinaryReleaseResult, PlayBinaryReleaseWithMappingParams,
    PlayBinaryReleaseWithMappingResult, PlayDeobfuscationUploadParams,
    PlayDeobfuscationUploadResult, PlayInAppProduct, PlayInAppProductIssue,
    PlayInAppProductListing, PlayInAppProductValidationReport, PlayInAppProductsSyncResult,
    PlayMoney, PlayPromoteTrackParams, PlayPromoteTrackResult, PlayRolloutAction,
    PlayRolloutControlParams, PlayRolloutControlResult, PlayStagedRolloutUpdateParams,
    PlayTrackRelease, PlayUploadParams, PlayWorkflowResult, TestFlightUploadParams,
    TestFlightWorkflowResult, TransientFault, PLAY_IAP_MAX_DESCRIPTION_CHARS, PLAY_IAP_MAX_SKU_LEN,
    PLAY_IAP_MAX_TITLE_CHARS,
};
pub use apk_signature::{
    build_jar_manifest_and_sf, parse_jar_manifest, verify_apk_manifest_bytes,
    verify_apk_manifest_file, verify_apk_manifest_zip, ApkIntegrityIssue, ApkIntegritySeverity,
    ApkManifestVerificationReport, ManifestSection, ParsedJarManifest, SignatureFileVerification,
};
pub use archive::{
    build_macho_fat, build_macho_thin, encode_android_axml_manifest, encode_android_proto_manifest,
    encode_bundle_config_pb, inspect_android_archive_bytes, inspect_archive_bytes,
    inspect_archive_file, inspect_ipa_bytes, parse_android_axml_manifest,
    parse_android_manifest_auto, parse_android_proto_manifest, parse_bundle_config_pb,
    parse_macho_architectures, AndroidArchiveInspection, AndroidArchiveKind, AndroidManifestFormat,
    AndroidSigningInfo, BundleConfigSummary, IpaInspection, IpaProvisioningSummary,
    MobileArchiveReport, ParsedAndroidManifest, MACHO_CPU_TYPE_ARM, MACHO_CPU_TYPE_ARM64,
    MACHO_CPU_TYPE_X86, MACHO_CPU_TYPE_X86_64,
};
pub use artifacts::{
    diff_builds_bytes, diff_builds_files, inspect_apk_detailed_bytes, inspect_apk_detailed_file,
    inspect_apk_detailed_zip, inspect_ipa_detailed_bytes, inspect_ipa_detailed_file,
    inspect_ipa_detailed_zip, is_dangerous_android_permission, is_sensitive_ios_permission_key,
    parse_apk_signing_block, ApkDetailedReport, ApkNativeAbiInventory, ApkSigningBlockInfo,
    ApkSigningSummary, ArtifactIssueSeverity, ArtifactPreflightIssue, BuildArtifactKind,
    BuildDiffOptions, BuildDiffReport, ComponentSizeBreakdown, ComponentSizeDiff,
    IpaDetailedReport, IpaEmbeddedProvisionSummary, IpaExtensionSummary, IpaFrameworkInfo,
    MachoSliceSummary, ANDROID_DANGEROUS_PERMISSIONS, APK_SIG_BLOCK_MAGIC,
    APK_SIG_SCHEME_V2_BLOCK_ID, APK_SIG_SCHEME_V31_BLOCK_ID, APK_SIG_SCHEME_V3_BLOCK_ID,
    APK_SOURCE_STAMP_V1_BLOCK_ID, APK_SOURCE_STAMP_V2_BLOCK_ID, IOS_SENSITIVE_USAGE_KEYS,
};
pub use ast::{
    Appfile, CallExpr, Deliverfile, Expr, Fastfile, Gymfile, HookBlock, LaneDef, Matchfile,
    PlatformBlock, PluginSpec, Pluginfile, Scanfile, Snapfile, Span, Stmt, StringPart, Supplyfile,
    Value,
};
pub use audit::{
    build_sarif_2_1_0, normalize_artifact_uri, run_unified_audit_from_files,
    run_unified_audit_in_memory, validate_sarif_2_1_0, BuildDiffAuditInput, SarifArtifactLocation,
    SarifInvocation, SarifInvocationProperties, SarifLevel, SarifLocation, SarifLog, SarifMessage,
    SarifPhysicalLocation, SarifRegion, SarifReportingDescriptor, SarifResult,
    SarifResultProperties, SarifRuleDefaultConfiguration, SarifRuleProperties, SarifRun, SarifTool,
    SarifToolComponent, SarifValidationReport, UnifiedAuditFinding, UnifiedAuditInput,
    UnifiedAuditOptions, UnifiedAuditReport, SARIF_2_1_0_SCHEMA, SARIF_2_1_0_VERSION,
    SARIF_TOOL_INFO_URI,
};
pub use axml::{
    encode_axml_manifest, inspect_apk_axml_bytes, parse_axml_document, parse_axml_manifest,
    validate_axml_manifest_release, AxmlAttribute, AxmlDocument, AxmlElement, AxmlManifestInfo,
    AxmlManifestSpec, AxmlPreflightIssue, AxmlPreflightSeverity, AxmlReleasePreflightReport,
    AxmlStringPoolEncoding, AxmlValue, ANDROID_ATTR_ALLOW_BACKUP, ANDROID_ATTR_COMPILE_SDK_VERSION,
    ANDROID_ATTR_DEBUGGABLE, ANDROID_ATTR_EXPORTED, ANDROID_ATTR_LABEL,
    ANDROID_ATTR_MIN_SDK_VERSION, ANDROID_ATTR_NAME, ANDROID_ATTR_TARGET_SDK_VERSION,
    ANDROID_ATTR_USES_CLEARTEXT_TRAFFIC, ANDROID_ATTR_VERSION_CODE, ANDROID_ATTR_VERSION_NAME,
    ANDROID_NAMESPACE_URI, AXML_STRING_POOL_SORTED_FLAG, AXML_STRING_POOL_UTF8_FLAG,
    MAX_AXML_ATTRS_PER_ELEMENT, MAX_AXML_CHUNKS, MAX_AXML_DEPTH, MAX_AXML_RESOURCE_MAP_ENTRIES,
    MAX_AXML_STRING_COUNT, MAX_AXML_TOTAL_STRING_BYTES, RES_STRING_POOL_TYPE,
    RES_VALUE_TYPE_ATTRIBUTE, RES_VALUE_TYPE_DIMENSION, RES_VALUE_TYPE_FLOAT,
    RES_VALUE_TYPE_FRACTION, RES_VALUE_TYPE_INT_BOOLEAN, RES_VALUE_TYPE_INT_DEC,
    RES_VALUE_TYPE_INT_HEX, RES_VALUE_TYPE_NULL, RES_VALUE_TYPE_REFERENCE, RES_VALUE_TYPE_STRING,
    RES_XML_CDATA_TYPE, RES_XML_END_ELEMENT_TYPE, RES_XML_END_NAMESPACE_TYPE,
    RES_XML_RESOURCE_MAP_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE,
};
pub use bplist::{
    detect_plist_format, encode_bplist, parse_bplist, parse_plist_bytes, PlistFormat, BPLIST_MAGIC,
};
pub use build_cmd::{
    compile_gradle_command, compile_gym_command, compile_scan_command, CompiledCommand,
};
pub use build_log::{
    aggregate_cobertura_reports, aggregate_junit_reports, parse_build_log, parse_cobertura_xml,
    parse_gradle_log, parse_junit_xml, parse_xcodebuild_log, AggregatedTestReport, BuildDiagnostic,
    BuildLogReport, BuildTool, CoberturaPackageSummary, CoberturaReport, DiagnosticSeverity,
    TestCaseResult, TestStatus, TestSuiteSummary,
};
pub use call_graph::{
    analyze_fastfile_call_graph, format_call_graph_dot, CallGraphEdge, CallGraphNode,
    FastfileCallGraph,
};
pub use ci_gen::{
    generate_ci_workflow_from_fastfile, generate_ci_workflow_from_file, inspect_fastfile_for_ci,
    posix_shell_quote, validate_generated_workflow, yaml_double_quote, AndroidSigningMode,
    CiDetectedLane, CiFastfileInspection, CiGenOptions, CiGenProvider, CiGenResult, CiLaneRole,
    IosSigningMode, BITRISE_STEP_CACHE_PULL, BITRISE_STEP_CACHE_PUSH, BITRISE_STEP_DEPLOY,
    BITRISE_STEP_GIT_CLONE, BITRISE_STEP_SCRIPT, GH_ACTION_CACHE, GH_ACTION_CHECKOUT,
    GH_ACTION_SETUP_JAVA, GH_ACTION_SETUP_XCODE, GH_ACTION_UPLOAD_ARTIFACT,
};
pub use ci_helpers::{
    build_slack_block_kit_payload, changelog_from_git_repo, detect_ci_provider,
    format_changelog_from_commits, format_ci_annotations, format_gitlab_code_quality_json,
    is_ci_env, parse_git_log_records, send_slack_notification, AnnotationSeverity,
    ChangelogOptions, CiAnnotation, CiProvider, GitCommit, MergeCommitFiltering,
    SlackNotificationParams,
};
pub use coverage::{
    coverage_gate_to_annotations, detect_coverage_format, evaluate_coverage_gate,
    format_coverage_annotations, format_coverage_gitlab_code_quality, format_coverage_markdown,
    format_pct_x100, glob_matches, merge_coverage_reports, parse_cobertura_coverage,
    parse_coverage_auto, parse_coverage_pct_x100, parse_coverage_with_format, parse_jacoco_xml,
    parse_lcov, CoverageFormat, CoverageGateOptions, CoverageGateReport, CoverageReport,
    CoverageViolation, FileCoverage,
};
pub use crypto::{
    base64_decode, base64_encode, base64_encode_wrapped, base64url_decode, base64url_encode,
    es256_generate_keypair_pem, es256_public_key_pem_from_private, es256_sign_p8_pem,
    es256_verify_pem, hex_decode, hex_encode, hmac_sha256, md5_digest, rs256_generate_keypair_pem,
    rs256_public_key_pem_from_private, rs256_sign_pem, rs256_verify_pem, sha1, sha256,
};
pub use deeplinks::{
    android_host_matches_pattern, android_path_pattern_matches, apple_host_matches_domain,
    classify_android_sha256_fingerprint, deeplinks_report_to_sarif,
    deeplinks_report_to_unified_findings, is_valid_android_package_name, is_valid_apple_app_id,
    normalize_sha256_colon_hex, parse_aasa_bytes, parse_aasa_file, parse_aasa_str,
    parse_android_manifest_deeplinks_xml, parse_assetlinks_bytes, parse_assetlinks_file,
    parse_assetlinks_str, parse_associated_domain_entry, parse_deeplink_url, simulate_aasa_route,
    simulate_android_route, validate_aasa, validate_assetlinks, verify_deeplinks_from_paths,
    verify_deeplinks_in_memory, wildcard_match, AasaComponentRule, AasaCrossCheckContext,
    AasaDetailEntry, AasaQueryMatcher, AndroidAppLinkFilter, AndroidIntentData,
    AndroidRouteMatchResult, AssetLinkStatement, AssetLinksCrossCheckContext, DeepLinkIssue,
    DeepLinkSeverity, DeepLinkUrlSimulation, DeepLinkVerificationReport, DeepLinkVerifyInput,
    DeepLinkVerifyPaths, IosRouteMatchResult, ParsedAasa, ParsedAndroidDeepLinkManifest,
    ParsedAssetLinks, ParsedAssociatedDomain, ParsedDeepLinkUrl, Sha256FingerprintValidity,
    AASA_MAX_BYTES, ANDROID_ACTION_VIEW, ANDROID_CATEGORY_BROWSABLE, ANDROID_CATEGORY_DEFAULT,
    ANDROID_GET_LOGIN_CREDS_RELATION, ANDROID_HANDLE_ALL_URLS_RELATION, ASSETLINKS_MAX_BYTES,
};
pub use deliver_preflight::{
    build_minimal_jpeg, build_minimal_png, classify_ios_screenshot_slot, escape_html,
    inspect_image_header, load_screenshots_dir, preflight_android_dir, preflight_android_supply,
    preflight_ios_deliver, preflight_ios_dir, render_deliver_html_preview, sanitize_href,
    DeliverPreflightReport, ImageFormat, ImageHeaderInfo, ScreenshotInspection,
    ANDROID_MAX_SCREENSHOTS_PER_SLOT, ANDROID_MAX_SCREENSHOT_PX, ANDROID_MIN_SCREENSHOT_PX,
    IOS_MAX_SCREENSHOTS_PER_SLOT,
};
pub use doctor::{
    doctor_report_to_annotations, format_doctor_annotations, format_doctor_gitlab_code_quality,
    run_doctor, DoctorCheckResult, DoctorCheckStatus, DoctorDiagnostic, DoctorOptions,
    DoctorReport, DoctorSeverity, DoctorSummary, DEFAULT_MIN_PLAY_TARGET_SDK,
    EXPIRY_WARNING_WINDOW_SECS,
};
pub use dotenv::{
    load_fastlane_dotenv, load_fastlane_dotenv_from_map, parse_dotenv, parse_dotenv_with_context,
};
pub use engine::{
    canonical_action_name, execute_fastfile, list_lanes, plan_lane, ExecutionConfig,
    ExecutionTrace, LanePlan, LaneSummary, StepPhase, StepStatus, TraceStep,
};
pub use error::FastlaneError;
pub use export_options::{
    generate_export_options_plist, parse_export_options_plist_bytes,
    parse_export_options_plist_file, validate_export_options, ExportOptions, ExportOptionsIssue,
    ExportOptionsReport, ExportOptionsSeverity, VALID_EXPORT_METHODS,
};
pub use gradle::{
    bump_gradle, parse_gradle_config, parse_gradle_version, update_gradle_config, GradleBumpResult,
    GradleConfigInfo, GradleConfigUpdate, GradleConfigUpdateResult, GradleSigningConfig,
    GradleVersionInfo, VersionCodeUpdate,
};
pub use http::{
    send_http_request, send_http_request_binary, send_http_request_binary_with_retry,
    send_http_request_with_retry, split_http_url, HttpRequest, HttpResponse, MockRouteResponse,
    RecordedRequest, RecordingMockServer, RetryOutcome, RetryPolicy,
};
pub use ios_preflight::{
    compute_expected_icon_pixels, inspect_zip_app_extensions, parse_entitlements_bytes,
    validate_appiconset_dir, validate_appiconset_map, validate_entitlements_against_profile,
    validate_entitlements_map, validate_ipa_preflight_bytes, validate_ipa_preflight_file,
    validate_ipa_preflight_zip, AppExtensionInspection, AppIconIssue, AppIconSlotInspection,
    AppIconValidationReport, EntitlementIssue, EntitlementsValidationReport,
    EntitlementsVerifyOptions, ExportComplianceStatus, IosPreflightSeverity, IpaPreflightIssue,
    IpaPreflightOptions, IpaPreflightReport, UsageDescriptionRequirement,
};
pub use l10n::{
    audit_l10n_catalog, audit_l10n_from_paths, builtin_store_metadata_limit, decode_strings_bytes,
    export_xliff_1_2, extract_format_specifiers, format_signature, l10n_report_to_sarif,
    l10n_report_to_unified_findings, load_l10n_from_map, load_l10n_from_paths,
    locale_from_android_values_dir, locale_from_ios_lproj_dir, parse_android_strings_xml,
    parse_ios_strings, parse_ios_strings_bytes, parse_ios_stringsdict_bytes,
    parse_ios_stringsdict_str, parse_xcstrings, parse_xliff_1_2, validate_xliff_1_2, FormatArgType,
    FormatScanResult, FormatSpecifier, L10nAuditOptions, L10nAuditReport, L10nCatalog,
    L10nDuplicateKey, L10nEntry, L10nEntryKind, L10nFile, L10nFileFormat, L10nIssue,
    L10nParseDiagnostic, L10nPlatform, L10nSeverity, L10nTranslationState, LocaleL10nSummary,
    XliffDocument, XliffExportOptions, XliffExportResult, XliffFile, XliffTransUnit,
    XliffValidationReport, MAX_L10N_FILE_BYTES, MAX_L10N_XML_DEPTH, VALID_PLURAL_CATEGORIES,
    VALID_XCSTRINGS_DEVICES, XLIFF_1_2_NAMESPACE,
};
pub use macho::{
    build_macho_64, build_macho_fat_from_slices, format_macho_packed_version, format_macho_uuid,
    inspect_dsym_zip_bytes, macho_arch_name, pack_macho_version, parse_macho_bytes,
    parse_macho_file, parse_macho_uuid_str, verify_ipa_dsym_match_bytes,
    verify_ipa_dsym_match_files, DsymBinaryMatch, DsymBundleInspection, DsymMatchStatus,
    DsymUuidMismatch, DsymVerificationIssue, DsymVerificationReport, DsymVerificationSeverity,
    DsymZipInspection, MachoBinaryInfo, MachoBuildTool, MachoBuildVersion, MachoBuildVersionSpec,
    MachoCodeSignatureInfo, MachoEncryptionInfo, MachoFileType, MachoKind, MachoSliceInfo,
    MachoSliceSpec, CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64, FAT_CIGAM,
    FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, LC_BUILD_VERSION, LC_CODE_SIGNATURE, LC_ENCRYPTION_INFO,
    LC_ENCRYPTION_INFO_64, LC_UUID, LC_VERSION_MIN_IPHONEOS, LC_VERSION_MIN_MACOSX,
    LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS, MAX_BUILD_TOOLS, MAX_FAT_SLICES,
    MAX_LOAD_COMMANDS, MH_BUNDLE, MH_CIGAM, MH_CIGAM_64, MH_DSYM, MH_DYLIB, MH_EXECUTE, MH_MAGIC,
    MH_MAGIC_64, MH_OBJECT, MH_PIE, MH_TWOLEVEL,
};
pub use match_vault::{
    decrypt_match_file_auto, decrypt_match_file_with_kdf, decrypt_openssl_base64,
    decrypt_openssl_raw, encrypt_openssl_base64, encrypt_openssl_base64_with_salt,
    encrypt_openssl_raw, encrypt_openssl_raw_with_salt, extract_mobileprovision_plist_xml,
    parse_mobileprovision, parse_xml_plist_value, wrap_plist_in_cms_envelope, DecryptedMatchFile,
    MobileProvision, OpenSslKdf, PlistValue, ProvisioningProfileType,
    OPENSSL_DEFAULT_PBKDF2_ITERATIONS, OPENSSL_SALTED_MAGIC,
};
pub use metadata::{
    load_android_metadata, load_ios_metadata, parse_android_metadata_map, parse_ios_metadata_map,
    validate_android_metadata, validate_ios_metadata, AndroidLocaleMetadata, AndroidMetadata,
    IosLocaleMetadata, IosMetadata, MetadataIssue, MetadataSeverity, MetadataValidationReport,
    ANDROID_CHANGELOG_MAX_CHARS, ANDROID_FULL_DESCRIPTION_MAX_CHARS,
    ANDROID_SHORT_DESCRIPTION_MAX_CHARS, ANDROID_TITLE_MAX_CHARS, IOS_DESCRIPTION_MAX_CHARS,
    IOS_KEYWORDS_MAX_CHARS, IOS_NAME_MAX_CHARS, IOS_PROMOTIONAL_TEXT_MAX_CHARS,
    IOS_RELEASE_NOTES_MAX_CHARS, IOS_SUBTITLE_MAX_CHARS,
};
pub use migrate::{
    analyze_fastfile_migration, format_migration_report, scaffold_fastlane_project,
    write_scaffold_to_dir, ActionMigrationItem, ActionSupportTier, InitPlatform,
    LaneMigrationSummary, MigrationAnalysisReport, MigrationReadiness, MigrationRecommendation,
    ScaffoldPlan,
};
pub use parser::{
    load_fastfile_with_imports, load_fastlane_config_bundle, parse_appfile, parse_deliverfile,
    parse_fastfile, parse_fastfile_with_imports, parse_gymfile, parse_matchfile, parse_pluginfile,
    parse_scanfile, parse_snapfile, parse_supplyfile, resolve_confined_import_path,
    FastlaneConfigBundle,
};
pub use pb::{
    decode_zigzag32, decode_zigzag64, encode_aapt_feature_manifest, encode_aapt_manifest,
    encode_bundle_config_detailed, encode_zigzag32, encode_zigzag64, inspect_aab_protobuf_bytes,
    inspect_aab_protobuf_file, parse_aapt_manifest, parse_aapt_xml_node,
    parse_bundle_config_detailed, validate_aab_feature_delivery_bytes,
    validate_aab_feature_delivery_file, validate_aab_release, AabBudgetOptions,
    AabFeatureDeliveryReport, AabFeatureModuleInfo, AabFeatureModuleSpec, AabManifestComponent,
    AabManifestInfo, AabManifestSpec, AabPreflightIssue, AabPreflightSeverity, AabProtobufReport,
    AabReleasePreflightReport, AaptXmlAttribute, AaptXmlElement, AaptXmlValue, BundleConfigDetails,
    BundleSplitDimension, BundleType, PlayFeatureCondition, PlayModuleDeliveryMode, ProtoDecoder,
    ProtoEncoder, ProtoField, ProtoValue, SplitDimensionKind, WireType, ANDROID_DIST_NS,
    DEFAULT_PLAY_MAX_BASE_BYTES, DEFAULT_PLAY_MAX_INSTALL_TIME_BYTES, MAX_PROTO_DEPTH,
    MAX_PROTO_FIELDS, MAX_VARINT_BYTES,
};
pub use pbxproj::{
    format_openstep_string, increment_pbxproj_build_number, increment_pbxproj_version_number,
    inspect_pbxproj, parse_openstep_plist, update_pbxproj_app_identifier,
    update_pbxproj_code_signing, ByteSpan, CodeSigningUpdate, OpenStepEntry, OpenStepNode,
    OpenStepValue, PbxBuildConfigSummary, PbxFilter, PbxMutationResult, PbxSettingChange,
    PbxTargetSummary, PbxprojSummary,
};
pub use plist::{
    bump_plist, bump_semver, get_plist_string, increment_build_string, parse_plist_top_level,
    BuildNumberUpdate, PlistBumpResult, VersionBumpKind, VersionUpdate,
};
pub use privacy_manifest::{
    allowed_reasons_for_api_category, category_for_reason_code, inspect_archive_privacy_manifests,
    inspect_xcframework_dir_privacy_manifests, inspect_zip_privacy_manifests,
    validate_privacy_manifest_bytes, validate_privacy_manifest_file, AccessedApiEntry,
    BundlePrivacyReport, CollectedDataEntry, EmbeddedPrivacyManifest, PrivacyIssueSeverity,
    PrivacyManifest, PrivacyManifestIssue, PrivacyManifestReport, OFFICIAL_COLLECTED_DATA_PURPOSES,
    OFFICIAL_COLLECTED_DATA_TYPES, REQUIRED_REASON_API_TABLES,
};
pub use provisioning::{
    build_cms_signed_mobileprovision, enrich_signing_target_from_xcarchive,
    extract_bundle_id_from_info_plist, normalize_thumbprint, parse_mobileprovision_cms,
    parse_mobileprovision_file, validate_signing_matrix, validate_signing_paths,
    validate_xcarchive_map_signing, CmsEnvelopeInfo, DistributionChannel, EmbeddedDeveloperCert,
    ParsedMobileProvision, SigningMatrixIssue, SigningMatrixReport, SigningMatrixSeverity,
    SigningMatrixTarget, DEFAULT_EXPIRY_WARNING_DAYS, OID_PKCS7_DATA, OID_PKCS7_SIGNED_DATA,
};
pub use redact::{
    is_sensitive_key, SecretRedactor, REDACTED_PLACEHOLDER, REDACTED_PRIVATE_KEY,
    REDACTED_SLACK_TOKEN, REDACTED_SLACK_WEBHOOK,
};
pub use release::{
    build_github_release_payload, build_gitlab_release_payload, calculate_next_semver,
    generate_grouped_changelog, parse_conventional_commit, parse_semver, publish_github_release,
    publish_gitlab_release, start_stateful_github_release_mock, start_stateful_gitlab_release_mock,
    CommitCategory, GitHubReleaseParams, GitHubReleaseResult, GitLabAssetLink, GitLabReleaseParams,
    GitLabReleaseResult, GroupedChangelogOptions, ParsedConventionalCommit, ReleaseAsset,
    ReleaseMockConfig, SemVer, SemVerBumpLevel, SemVerCalculation, SemVerCalculationOptions,
};
pub use release_train::{
    evaluate_train_step, manual_rollback_train, resume_halted_train, simulate_release_train,
    validate_train_policy, verify_audit_trail, AuditPayload, AuditSigningKey,
    AuditTrailVerificationReport, AuditVerificationKey, GateOutcome, ReleaseTrain,
    ReleaseTrainPolicy, SignedAuditEntry, StageTelemetry, TrainDecision, TrainEvaluationResult,
    TrainGateCheck, TrainState, DEFAULT_MAX_ANR_RATE_PCT, DEFAULT_MAX_COLD_START_P95_REGRESSION_MS,
    DEFAULT_MAX_COLD_START_P95_REGRESSION_PCT, DEFAULT_MIN_ACTIVE_USERS,
    DEFAULT_MIN_CRASH_FREE_SESSIONS_PCT, DEFAULT_MIN_SOAK_HOURS, DEFAULT_ROLLBACK_ANR_RATE_PCT,
    DEFAULT_ROLLBACK_COLD_START_P95_REGRESSION_MS, DEFAULT_ROLLBACK_CRASH_FREE_SESSIONS_PCT,
    DEFAULT_ROLLOUT_STAGES_PCT, GENESIS_AUDIT_SHA256,
};
pub use retrace::{
    infer_java_source_file, parse_proguard_mapping, parse_proguard_mapping_file,
    retrace_stack_trace, ClassMapping, FieldMapping, MethodMapping, ProguardMapping,
    ProguardMappingMetadata, ProguardMappingSummary, ResolvedFrame, RetraceReport, RetracedFrame,
    MAX_MAPPING_BYTES, MAX_MAPPING_LINES, MAX_STACK_TRACE_LINES,
};
pub use screenshots::{
    build_jpeg_bytes, build_png_bytes, classify_app_store_slot, is_valid_play_aspect_ratio,
    parse_image_header, parse_jpeg_header, parse_png_header, validate_screenshots_dir,
    validate_screenshots_map, LocaleScreenshotSummary, NativeImageFormat, NativeImageHeader,
    PngColorType, ScreenshotAssetReport, ScreenshotIssue, ScreenshotPlatform,
    ScreenshotPreflightReport, ScreenshotSeverity, ScreenshotValidationOptions,
    IOS_MARKETING_ICON_SIZE, IOS_MAX_PER_SLOT, PLAY_FEATURE_GRAPHIC_HEIGHT,
    PLAY_FEATURE_GRAPHIC_WIDTH, PLAY_ICON_SIZE, PLAY_MAX_DIMENSION_PX, PLAY_MAX_PER_SLOT,
    PLAY_MIN_DIMENSION_PX, PLAY_TV_BANNER_HEIGHT, PLAY_TV_BANNER_WIDTH, PNG_MAGIC,
};
pub use store_release::{
    asc_cancel_review_submission, asc_create_and_attach_encryption_declaration,
    asc_create_phased_release, asc_delete_phased_release, asc_patch_age_rating_declaration,
    asc_submit_and_poll_review, asc_update_phased_release, evaluate_release_gate,
    execute_android_governed_release, execute_ios_governed_release, is_valid_iso3166_alpha2,
    play_fetch_country_availability, play_upload_internal_app_sharing,
    start_stateful_asc_release_mock, start_stateful_gplay_governance_mock,
    validate_age_rating_declaration, validate_phased_release_transition,
    validate_play_country_matrix, AgeRatingDeclarationSpec, AgeRatingFrequency,
    AgeRatingPatchResult, AgeRatingValidationReport, AndroidGovernedReleaseParams,
    AndroidGovernedReleaseResult, AppEncryptionDeclarationResult, AppEncryptionDeclarationSpec,
    AscReleaseMockConfig, AscReviewSubmissionParams, GplayGovernanceMockConfig,
    IosGovernedReleaseParams, IosGovernedReleaseResult, PhasedReleaseRecord, PhasedReleaseState,
    PlayArtifactKind, PlayCountryMatrixIssue, PlayCountryMatrixReport, PlayCountryTargetingSpec,
    PlayInternalSharingUploadParams, PlayInternalSharingUploadResult, PlayTrackCountryAvailability,
    ReleaseGateCheckResult, ReleaseGateMetrics, ReleaseGatePolicy, ReleaseGateReport,
    ReviewSubmissionItemIssue, ReviewSubmissionResult, ReviewSubmissionState,
};
pub use store_sync::{
    android_metadata_to_field_maps, execute_deliver_incremental_sync,
    execute_supply_incremental_sync, ios_metadata_to_field_maps, plan_deliver_diff,
    plan_store_diff_generic, plan_supply_diff, start_stateful_deliver_sync_mock,
    start_stateful_supply_sync_mock, DeliverIncrementalSyncParams, LocalScreenshotAsset,
    LocaleSyncAction, RemoteLocaleState, RemoteScreenshotAsset, ScreenshotSyncAction,
    StoreDiffOptions, StoreSyncExecutionResult, StoreSyncMockConfig, StoreSyncPlan,
    SupplyIncrementalSyncParams,
};
pub use storekit::{
    is_valid_storekit_locale, is_valid_storekit_product_id, parse_iso8601_timestamp,
    parse_storekit_price, validate_storekit_file, validate_storekit_str, ParsedStoreKitPrice,
    StoreKitAuditReport, StoreKitIssue, StoreKitSeverity, StoreKitValidationOptions,
    VALID_OFFER_PAYMENT_MODES, VALID_OFFER_PERIODS, VALID_PRODUCT_TYPES, VALID_RECURRING_PERIODS,
};
pub use supply_chain::{
    audit_dependencies, audit_report_to_annotations, build_cocoapods_purl, build_maven_purl,
    build_swift_purl, classify_gradle_version, deterministic_cyclonedx_serial_number,
    discover_mobile_lockfiles, format_audit_annotations, format_audit_gitlab_code_quality,
    generate_cyclonedx_1_5_sbom, is_valid_purl, license_matches_denied, load_mobile_dependencies,
    parse_gradle_libs_versions_toml, parse_gradle_lockfile, parse_lockfile_auto,
    parse_package_resolved, parse_podfile_lock, validate_cyclonedx_1_5_sbom, AuditSeverity,
    CycloneDxBom, CycloneDxComponent, CycloneDxDependencyNode, CycloneDxHash,
    CycloneDxLicenseEntry, CycloneDxLicenseInner, CycloneDxMetadata, CycloneDxProperty,
    CycloneDxRootComponent, CycloneDxSbomOptions, CycloneDxToolComponent, CycloneDxTools,
    CycloneDxValidationReport, DependencyAuditFinding, DependencyAuditOptions,
    DependencyAuditReport, DependencyEcosystem, MobileDependency, PinningKind,
    CYCLONEDX_1_5_SCHEMA, CYCLONEDX_BOM_FORMAT, CYCLONEDX_SPEC_VERSION,
};
pub use testers::{
    is_valid_email, parse_rfc4180_csv, parse_testers_csv, sync_testflight_testers_csv,
    BetaTesterRecord, TestFlightBulkSyncParams, TestFlightBulkSyncResult, TesterCsvParseReport,
    TesterCsvRowError, TesterSyncOutcome, TesterSyncStatus,
};
pub use x509::{
    build_x509_cert_der, bundle_id_matches_pattern, parse_iso8601_utc_to_unix, parse_x509_auto,
    parse_x509_der, parse_x509_pem, pem_to_x509_der, utc_ymdhms_to_unix, verify_signing_identity,
    x509_der_to_pem, SigningIssue, SigningIssueSeverity, SigningVerificationReport,
    SigningVerifyOptions, TestX509Spec, X509Certificate,
};
pub use xcarchive::{
    classify_extension_point, inspect_xcarchive_dir, inspect_xcarchive_map,
    inspect_xcarchive_zip_bytes, is_strict_bundle_id_child, parse_os_version, XcarchiveAppInfo,
    XcarchiveDsymInfo, XcarchiveEntitlementsSummary, XcarchiveExtensionInfo, XcarchiveIssue,
    XcarchiveOptions, XcarchiveReport, XcarchiveRootInfo, XcarchiveSeverity, XcarchiveWatchAppInfo,
    KNOWN_EXTENSION_POINT_IDS,
};
pub use zip::{
    crc32_ieee, validate_entry_path, SafeZipArchive, ZipEntryMeta, ZipLimits, ZipWriter,
    DEFAULT_MAX_ARCHIVE_ENTRIES, DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    DEFAULT_MAX_COMPRESSION_RATIO,
};

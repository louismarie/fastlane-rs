#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod api;
pub mod archive;
pub mod ast;
pub mod bplist;
pub mod build_cmd;
pub mod build_log;
pub mod crypto;
pub mod dotenv;
pub mod engine;
pub mod error;
pub mod gradle;
pub mod http;
pub mod lexer;
pub mod match_vault;
pub mod metadata;
pub mod parser;
pub mod plist;
pub mod zip;

pub use api::{
    decode_jwt, start_stateful_asc_mock, start_stateful_asc_mock_with_config,
    start_stateful_gplay_mock, start_stateful_gplay_mock_with_config, verify_es256_jwt,
    verify_rs256_jwt, AppStoreConnectClaims, AppStoreConnectClient, AppStoreConnectJwtConfig,
    AscMockConfig, AscMockSeedBuild, ChunkedTestFlightResult, ChunkedTestFlightUploadParams,
    DecodedJwt, FullTestFlightReleaseParams, FullTestFlightReleaseResult, GooglePlayClient,
    GooglePlayServiceAccountJwt, GoogleServiceAccountJson, GplayMockConfig, JwtHeader,
    OAuthTokenResponse, PlayBinaryReleaseParams, PlayBinaryReleaseResult, PlayPromoteTrackParams,
    PlayPromoteTrackResult, PlayStagedRolloutUpdateParams, PlayTrackRelease, PlayUploadParams,
    PlayWorkflowResult, TestFlightUploadParams, TestFlightWorkflowResult, TransientFault,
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
pub use ast::{
    Appfile, CallExpr, Deliverfile, Expr, Fastfile, Gymfile, HookBlock, LaneDef, Matchfile,
    PlatformBlock, Span, Stmt, StringPart, Value,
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
pub use crypto::{
    base64_decode, base64_encode, base64_encode_wrapped, base64url_decode, base64url_encode,
    es256_generate_keypair_pem, es256_public_key_pem_from_private, es256_sign_p8_pem,
    es256_verify_pem, hex_decode, hex_encode, hmac_sha256, md5_digest, rs256_generate_keypair_pem,
    rs256_public_key_pem_from_private, rs256_sign_pem, rs256_verify_pem, sha256,
};
pub use dotenv::{
    load_fastlane_dotenv, load_fastlane_dotenv_from_map, parse_dotenv, parse_dotenv_with_context,
};
pub use engine::{
    canonical_action_name, execute_fastfile, list_lanes, plan_lane, ExecutionConfig,
    ExecutionTrace, LanePlan, LaneSummary, StepPhase, StepStatus, TraceStep,
};
pub use error::FastlaneError;
pub use gradle::{
    bump_gradle, parse_gradle_version, GradleBumpResult, GradleVersionInfo, VersionCodeUpdate,
};
pub use http::{
    send_http_request, send_http_request_binary, send_http_request_binary_with_retry,
    send_http_request_with_retry, split_http_url, HttpRequest, HttpResponse, MockRouteResponse,
    RecordedRequest, RecordingMockServer, RetryOutcome, RetryPolicy,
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
pub use parser::{
    load_fastfile_with_imports, parse_appfile, parse_deliverfile, parse_fastfile,
    parse_fastfile_with_imports, parse_gymfile, parse_matchfile, resolve_confined_import_path,
};
pub use plist::{
    bump_plist, bump_semver, get_plist_string, increment_build_string, parse_plist_top_level,
    BuildNumberUpdate, PlistBumpResult, VersionBumpKind, VersionUpdate,
};
pub use zip::{
    crc32_ieee, validate_entry_path, SafeZipArchive, ZipEntryMeta, ZipLimits, ZipWriter,
    DEFAULT_MAX_ARCHIVE_ENTRIES, DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    DEFAULT_MAX_COMPRESSION_RATIO,
};

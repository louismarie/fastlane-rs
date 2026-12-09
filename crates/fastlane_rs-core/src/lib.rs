#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod api;
pub mod ast;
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

pub use api::{
    decode_jwt, start_stateful_asc_mock, start_stateful_gplay_mock, verify_es256_jwt,
    verify_rs256_jwt, AppStoreConnectClaims, AppStoreConnectClient, AppStoreConnectJwtConfig,
    ChunkedTestFlightResult, ChunkedTestFlightUploadParams, DecodedJwt, GooglePlayClient,
    GooglePlayServiceAccountJwt, GoogleServiceAccountJson, JwtHeader, OAuthTokenResponse,
    PlayBinaryReleaseParams, PlayBinaryReleaseResult, PlayTrackRelease, PlayUploadParams,
    PlayWorkflowResult, TestFlightUploadParams, TestFlightWorkflowResult,
};
pub use ast::{
    Appfile, CallExpr, Deliverfile, Expr, Fastfile, Gymfile, HookBlock, LaneDef, Matchfile,
    PlatformBlock, Span, Stmt, StringPart, Value,
};
pub use build_log::{
    parse_build_log, parse_gradle_log, parse_xcodebuild_log, BuildDiagnostic, BuildLogReport,
    BuildTool, DiagnosticSeverity, TestCaseResult, TestStatus, TestSuiteSummary,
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
    send_http_request, send_http_request_binary, split_http_url, HttpRequest, HttpResponse,
    MockRouteResponse, RecordedRequest, RecordingMockServer,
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
    parse_appfile, parse_deliverfile, parse_fastfile, parse_gymfile, parse_matchfile,
};
pub use plist::{
    bump_plist, bump_semver, get_plist_string, increment_build_string, parse_plist_top_level,
    BuildNumberUpdate, PlistBumpResult, VersionBumpKind, VersionUpdate,
};

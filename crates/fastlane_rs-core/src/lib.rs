#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod api;
pub mod ast;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod gradle;
pub mod http;
pub mod lexer;
pub mod parser;
pub mod plist;

pub use api::{
    decode_jwt, AppStoreConnectClaims, AppStoreConnectClient, AppStoreConnectJwtConfig, DecodedJwt,
    GooglePlayClient, GooglePlayServiceAccountJwt, JwtHeader, PlayTrackRelease, PlayUploadParams,
    PlayWorkflowResult, TestFlightUploadParams, TestFlightWorkflowResult,
};
pub use ast::{
    Appfile, CallExpr, Expr, Fastfile, HookBlock, LaneDef, Matchfile, PlatformBlock, Span, Stmt,
    StringPart, Value,
};
pub use crypto::{base64url_decode, base64url_encode, hmac_sha256, sha256};
pub use engine::{
    canonical_action_name, execute_fastfile, list_lanes, plan_lane, ExecutionConfig,
    ExecutionTrace, LanePlan, LaneSummary, StepPhase, StepStatus, TraceStep,
};
pub use error::FastlaneError;
pub use gradle::{
    bump_gradle, parse_gradle_version, GradleBumpResult, GradleVersionInfo, VersionCodeUpdate,
};
pub use http::{
    send_http_request, HttpRequest, HttpResponse, MockRouteResponse, RecordedRequest,
    RecordingMockServer,
};
pub use parser::{parse_appfile, parse_fastfile, parse_matchfile};
pub use plist::{
    bump_plist, bump_semver, get_plist_string, increment_build_string, parse_plist_top_level,
    BuildNumberUpdate, PlistBumpResult, VersionBumpKind, VersionUpdate,
};

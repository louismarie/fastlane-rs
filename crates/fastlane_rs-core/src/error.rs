use thiserror::Error;

#[derive(Debug, Error)]
pub enum FastlaneError {
    #[error("lex error at {line}:{column}: {message}")]
    LexError {
        line: usize,
        column: usize,
        message: String,
    },

    #[error("parse error at {line}:{column}: {message}")]
    ParseError {
        line: usize,
        column: usize,
        message: String,
    },

    #[error("lane not found: {platform}:{lane}")]
    LaneNotFound { platform: String, lane: String },

    #[error("cannot invoke private lane directly: {platform}:{lane}")]
    PrivateLaneDirectInvocation { platform: String, lane: String },

    #[error("cyclic lane invocation detected: {}", stack.join(" -> "))]
    CyclicLaneCall { stack: Vec<String> },

    #[error("cyclic Fastfile import detected: {}", stack.join(" -> "))]
    CyclicImport { stack: Vec<String> },

    #[error("import path violation: {message}")]
    ImportPathError { message: String },

    #[error("action `{action}` failed: {message}")]
    ActionFailed { action: String, message: String },

    #[error("archive error: {message}")]
    ArchiveError { message: String },

    #[error("plist error: {message}")]
    PlistError { message: String },

    #[error("pbxproj error: {message}")]
    PbxprojError { message: String },

    #[error("certificate error: {message}")]
    CertificateError { message: String },

    #[error("signing verification error: {message}")]
    SigningError { message: String },

    #[error("screenshot error: {message}")]
    ScreenshotError { message: String },

    #[error("gradle error: {message}")]
    GradleError { message: String },

    #[error("api error: {message}")]
    ApiError { message: String },

    #[error("http error: {message}")]
    HttpError { message: String },

    #[error("crypto error: {message}")]
    CryptoError { message: String },

    #[error("match vault error: {message}")]
    VaultError { message: String },

    #[error("provisioning profile error: {message}")]
    ProvisioningProfileError { message: String },

    #[error("metadata error: {message}")]
    MetadataError { message: String },

    #[error("dotenv error: {message}")]
    DotenvError { message: String },

    #[error("build log error: {message}")]
    BuildLogError { message: String },

    #[error("coverage error: {message}")]
    CoverageError { message: String },

    #[error("app icon error: {message}")]
    AppIconError { message: String },

    #[error("entitlements error: {message}")]
    EntitlementsError { message: String },

    #[error("migration error: {message}")]
    MigrationError { message: String },

    #[error("supply-chain error: {message}")]
    SupplyChainError { message: String },

    #[error("storekit error: {message}")]
    StoreKitError { message: String },

    #[error("ci-gen error: {message}")]
    CiGenError { message: String },

    #[error("release-train error: {message}")]
    ReleaseTrainError { message: String },

    #[error("retrace error: {message}")]
    RetraceError { message: String },

    #[error("audit error: {message}")]
    AuditError { message: String },

    #[error("localization error: {message}")]
    L10nError { message: String },

    #[error("deep-link error: {message}")]
    DeepLinkError { message: String },

    #[error("i/o error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("json error: {0}")]
    JsonError(#[from] serde_json::Error),
}

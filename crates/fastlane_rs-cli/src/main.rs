#![forbid(unsafe_code)]

use clap::{Args, Parser, Subcommand};
use fastlane_rs_core::{
    analyze_fastfile_call_graph, analyze_fastfile_migration, asc_cancel_review_submission,
    asc_delete_phased_release, asc_update_phased_release, audit_dependencies,
    audit_l10n_from_paths, build_github_release_payload, build_gitlab_release_payload, bump_gradle,
    bump_plist, calculate_next_semver, decrypt_match_file_auto, deeplinks_report_to_sarif,
    detect_ci_provider, diff_builds_files, encrypt_openssl_base64, encrypt_openssl_raw,
    evaluate_coverage_gate, evaluate_release_gate, evaluate_train_step,
    execute_android_governed_release, execute_fastfile, execute_ios_governed_release,
    export_xliff_1_2, format_audit_annotations, format_audit_gitlab_code_quality,
    format_call_graph_dot, format_coverage_annotations, format_coverage_gitlab_code_quality,
    format_coverage_markdown, format_doctor_annotations, format_doctor_gitlab_code_quality,
    format_migration_report, format_pct_x100, generate_ci_workflow_from_file,
    generate_cyclonedx_1_5_sbom, generate_grouped_changelog, increment_pbxproj_build_number,
    increment_pbxproj_version_number, inspect_aab_protobuf_file, inspect_apk_axml_bytes,
    inspect_apk_detailed_file, inspect_archive_file, inspect_archive_privacy_manifests,
    inspect_ipa_detailed_file, inspect_pbxproj, inspect_xcarchive_dir, inspect_xcarchive_zip_bytes,
    inspect_xcframework_dir_privacy_manifests, l10n_report_to_sarif, list_lanes,
    load_android_metadata, load_fastfile_with_imports, load_fastlane_dotenv, load_ios_metadata,
    load_l10n_from_paths, load_mobile_dependencies, merge_coverage_reports, parse_appfile,
    parse_axml_manifest, parse_build_log, parse_coverage_auto, parse_coverage_pct_x100,
    parse_coverage_with_format, parse_deliverfile, parse_export_options_plist_file, parse_fastfile,
    parse_git_log_records, parse_gymfile, parse_matchfile, parse_mobileprovision, parse_pluginfile,
    parse_proguard_mapping_file, parse_scanfile, parse_snapfile, parse_supplyfile,
    parse_testers_csv, parse_x509_auto, plan_deliver_diff, plan_supply_diff, preflight_android_dir,
    preflight_ios_dir, render_deliver_html_preview, retrace_stack_trace, run_doctor,
    run_unified_audit_from_files, scaffold_fastlane_project, sync_testflight_testers_csv,
    update_pbxproj_app_identifier, update_pbxproj_code_signing, validate_aab_feature_delivery_file,
    validate_aab_release, validate_age_rating_declaration, validate_android_metadata,
    validate_appiconset_dir, validate_axml_manifest_release, validate_cyclonedx_1_5_sbom,
    validate_entitlements_against_profile, validate_generated_workflow, validate_ios_metadata,
    validate_ipa_preflight_file, validate_play_country_matrix, validate_privacy_manifest_file,
    validate_sarif_2_1_0, validate_screenshots_dir, validate_signing_paths, validate_storekit_file,
    validate_xliff_1_2, verify_apk_manifest_file, verify_audit_trail, verify_deeplinks_from_paths,
    verify_ipa_dsym_match_files, verify_signing_identity, write_scaffold_to_dir, AabBudgetOptions,
    AgeRatingDeclarationSpec, AndroidGovernedReleaseParams, AppEncryptionDeclarationSpec,
    AppStoreConnectClient, AppStoreConnectJwtConfig, AuditSigningKey, AuditVerificationKey,
    BuildDiffOptions, BuildNumberUpdate, BuildTool, CiGenOptions, CiGenProvider, CiProvider,
    CodeSigningUpdate, CoverageFormat, CoverageGateOptions, CycloneDxSbomOptions,
    DeepLinkVerifyPaths, DependencyAuditOptions, DistributionChannel, DoctorOptions,
    EntitlementsVerifyOptions, ExecutionConfig, GitHubReleaseParams, GitLabReleaseParams,
    GoogleServiceAccountJson, GroupedChangelogOptions, InitPlatform, IosGovernedReleaseParams,
    IpaPreflightOptions, L10nAuditOptions, MobileArchiveReport, OpenSslKdf, PbxFilter,
    PhasedReleaseState, PlayArtifactKind, PlayCountryTargetingSpec,
    PlayInternalSharingUploadParams, PlayTrackCountryAvailability, ProvisioningProfileType,
    ReleaseGateMetrics, ReleaseGatePolicy, ReleaseTrain, ReleaseTrainPolicy, RemoteLocaleState,
    RemoteScreenshotAsset, RetryPolicy, ScreenshotPlatform, ScreenshotValidationOptions,
    SecretRedactor, SemVerCalculationOptions, SigningMatrixTarget, SigningVerifyOptions,
    StageTelemetry, StoreDiffOptions, StoreKitValidationOptions, TestFlightBulkSyncParams,
    TrainDecision, UnifiedAuditOptions, Value, VersionBumpKind, VersionCodeUpdate, VersionUpdate,
    XcarchiveOptions, XliffExportOptions, ZipLimits, DEFAULT_EXPIRY_WARNING_DAYS,
    DEFAULT_MIN_PLAY_TARGET_SDK, DEFAULT_PLAY_MAX_BASE_BYTES, DEFAULT_PLAY_MAX_INSTALL_TIME_BYTES,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Parser)]
#[command(
    name = "fastlane-rs",
    version,
    about = "Single-binary Rust reimplementation of Fastlane for iOS and Android CI/CD pipelines.",
    args_conflicts_with_subcommands = true,
    subcommand_precedence_over_arg = true
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,

    #[command(subcommand)]
    command: Option<Command>,

    /// Platform name (e.g. ios, android)
    platform: Option<String>,

    /// Lane name to run (e.g. beta, release)
    lane: Option<String>,

    /// Path to Fastfile (defaults to ./fastlane/Fastfile or ./Fastfile)
    #[arg(long, value_name = "PATH")]
    fastfile: Option<PathBuf>,

    /// Plan and print execution trace without performing side effects
    #[arg(long)]
    dry_run: bool,

    /// Dotenv flavor (e.g. `--env staging` or `--env staging,ci`) OR inline `KEY=VAL` injection (repeatable)
    #[arg(long = "env", value_name = "FLAVOR_OR_KV")]
    envs: Vec<String>,

    /// Lane option (repeatable, format: key=val or key:val)
    #[arg(long = "option", value_name = "KEY=VAL")]
    options: Vec<String>,

    /// Emit structured JSON execution trace
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List available platforms, lane descriptions, and lanes in a Fastfile (or emit lane call-graph)
    Lanes {
        /// Path to Fastfile
        #[arg(long, value_name = "PATH")]
        fastfile: Option<PathBuf>,

        /// Emit lane call-graph analysis (cycles, unreachable private lanes, action inventory)
        #[arg(long)]
        graph: bool,

        /// Call-graph output format (`dot` or `json`, defaults to `dot` when `--graph` is set)
        #[arg(long, default_value = "dot")]
        format: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Surgically update CFBundleVersion and CFBundleShortVersionString in an Info.plist
    BumpPlist {
        /// Path to Info.plist
        path: PathBuf,

        /// Build number to set (or "increment" to auto-increment by 1)
        #[arg(long = "build-number", value_name = "N")]
        build_number: String,

        /// Optional marketing version to set (or "patch" / "minor" / "major")
        #[arg(long = "version", value_name = "V")]
        version: Option<String>,

        /// Print result without writing file
        #[arg(long)]
        dry_run: bool,
    },
    /// Surgically update versionCode and versionName in build.gradle / build.gradle.kts
    BumpGradle {
        /// Path to build.gradle or build.gradle.kts
        path: PathBuf,

        /// Version code integer to set (or "increment" to auto-increment by 1)
        #[arg(long = "version-code", value_name = "N")]
        version_code: String,

        /// Optional versionName to set (or "patch" / "minor" / "major")
        #[arg(long = "version-name", value_name = "V")]
        version_name: Option<String>,

        /// Print result without writing file
        #[arg(long)]
        dry_run: bool,
    },
    /// Encrypt a certificate or provisioning profile in OpenSSL-compatible `fastlane match` format
    MatchEncrypt {
        /// Input plaintext file
        input: PathBuf,

        /// Output encrypted file path
        #[arg(long, short)]
        output: PathBuf,

        /// Vault passphrase (defaults to MATCH_PASSWORD env var)
        #[arg(long)]
        passphrase: Option<String>,

        /// Use legacy OpenSSL EVP_BytesToKey MD5 instead of PBKDF2-SHA256
        #[arg(long)]
        legacy_md5: bool,

        /// Emit Base64-armored output (matching `openssl enc -a`)
        #[arg(long)]
        base64: bool,
    },
    /// Decrypt an OpenSSL-compatible `fastlane match` encrypted file
    MatchDecrypt {
        /// Input encrypted file (raw Salted__ or Base64-armored)
        input: PathBuf,

        /// Output decrypted file path
        #[arg(long, short)]
        output: PathBuf,

        /// Vault passphrase (defaults to MATCH_PASSWORD env var)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Inspect an Apple `.mobileprovision` CMS/PKCS#7 provisioning profile
    InspectProfile {
        /// Path to .mobileprovision file
        path: PathBuf,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect a binary mobile archive (`.ipa`, `.aab`, or `.apk`) with ZIP-bomb & path-traversal protection
    Inspect {
        /// Path to `.ipa`, `.aab`, or `.apk` archive
        path: PathBuf,

        /// Maximum uncompressed size cap in MiB (default 32 MiB)
        #[arg(long, default_value_t = 32)]
        max_mb: usize,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Validate iOS (`deliver`) or Android (`supply`) Fastlane metadata directory
    ValidateMetadata {
        /// Target store platform (`ios` or `android`)
        #[arg(long, default_value = "ios")]
        platform: String,

        /// Path to metadata directory (defaults to fastlane/metadata or fastlane/metadata/android)
        #[arg(long)]
        path: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Parse `xcodebuild` or `gradle` build & test logs into structured output and optional JUnit XML
    ParseLog {
        /// Build tool (`xcodebuild` or `gradle`)
        #[arg(long, default_value = "xcodebuild")]
        tool: String,

        /// Input build log file path
        input: PathBuf,

        /// Optional JUnit XML output path
        #[arg(long)]
        junit: Option<PathBuf>,

        /// Output parsed report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Sign a real cryptographic JWT (App Store Connect ES256 `.p8` or Google Play RS256 `service-account.json`)
    SignJwt {
        /// Provider (`asc` for App Store Connect ES256, `gplay` for Google Play RS256)
        #[arg(long)]
        provider: String,

        /// Path to `.p8` key (for `asc`) or `service-account.json` (for `gplay`)
        #[arg(long)]
        key_file: PathBuf,

        /// App Store Connect Key ID (`kid`, required for `asc`)
        #[arg(long)]
        key_id: Option<String>,

        /// App Store Connect Issuer ID (`iss`, required for `asc`)
        #[arg(long)]
        issuer_id: Option<String>,

        /// Token TTL in seconds (default 600 for ASC, 3600 for Google Play)
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Inspect or non-destructively mutate an Xcode `project.pbxproj` (preserving UUID comments & formatting)
    Pbxproj {
        /// Path to `project.pbxproj` or `<App>.xcodeproj`
        path: PathBuf,

        /// Filter to a specific native target name
        #[arg(long)]
        target: Option<String>,

        /// Filter to a specific build configuration (e.g. Release, Debug)
        #[arg(long)]
        configuration: Option<String>,

        /// Set or bump MARKETING_VERSION (`patch`, `minor`, `major`, or explicit version)
        #[arg(long = "version")]
        version: Option<String>,

        /// Set or increment CURRENT_PROJECT_VERSION (`increment` or explicit build number)
        #[arg(long = "build-number")]
        build_number: Option<String>,

        /// Set PRODUCT_BUNDLE_IDENTIFIER
        #[arg(long = "bundle-id")]
        bundle_id: Option<String>,

        /// Set CODE_SIGN_STYLE (`Automatic` or `Manual`)
        #[arg(long = "code-sign-style")]
        code_sign_style: Option<String>,

        /// Set DEVELOPMENT_TEAM
        #[arg(long = "team-id")]
        team_id: Option<String>,

        /// Set PROVISIONING_PROFILE_SPECIFIER
        #[arg(long = "profile-name")]
        profile_name: Option<String>,

        /// Set CODE_SIGN_IDENTITY
        #[arg(long = "code-sign-identity")]
        code_sign_identity: Option<String>,

        /// Preview changes without writing to disk
        #[arg(long)]
        dry_run: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify X.509 signing certificate compatibility against a `.mobileprovision` profile before building
    VerifySigning {
        /// Path to X.509 certificate (.cer DER or .pem)
        #[arg(long)]
        cert: PathBuf,

        /// Path to `.mobileprovision` file
        #[arg(long)]
        profile: PathBuf,

        /// Expected app bundle identifier (supports wildcard profile matching)
        #[arg(long)]
        bundle_id: Option<String>,

        /// Expected Apple Developer Team ID
        #[arg(long)]
        team_id: Option<String>,

        /// Expected aps-environment entitlement (`development` or `production`)
        #[arg(long)]
        aps_env: Option<String>,

        /// Expected profile type (`development`, `ad_hoc`, `app_store`, `enterprise`)
        #[arg(long)]
        profile_type: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run `deliver` (iOS) or `supply` (Android) metadata + screenshot preflight and optional XSS-safe HTML preview
    Preflight {
        /// Target store platform (`ios` or `android`)
        #[arg(long, default_value = "ios")]
        platform: String,

        /// Path to metadata directory
        #[arg(long)]
        metadata: Option<PathBuf>,

        /// Path to screenshots directory
        #[arg(long)]
        screenshots: Option<PathBuf>,

        /// Optional path to write static XSS-escaped HTML preview report
        #[arg(long)]
        html_out: Option<PathBuf>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Validate Apple `PrivacyInfo.xcprivacy` (XML, bplist00, standalone, `.ipa`, or `.xcframework`)
    PrivacyManifest {
        /// Path to `PrivacyInfo.xcprivacy`, `.ipa`, or `.xcframework`
        path: PathBuf,

        /// Require top-level app bundle `PrivacyInfo.xcprivacy` when inspecting an `.ipa`
        #[arg(long)]
        require_app_manifest: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Parse & validate an Xcode `ExportOptions.plist`
    ExportOptions {
        /// Path to `ExportOptions.plist`
        path: PathBuf,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify Android APK/AAB `META-INF/MANIFEST.MF` & `META-INF/*.SF` SHA-256 entry digests
    VerifyApk {
        /// Path to `.apk` or `.aab` archive
        path: PathBuf,

        /// Maximum uncompressed size cap in MiB (default 32 MiB)
        #[arg(long, default_value_t = 32)]
        max_mb: usize,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Single-command CI preflight checking Fastfile, *files, .pbxproj, Info.plist, PrivacyInfo.xcprivacy, ExportOptions.plist, build.gradle, signing cert/profile, APK integrity & store metadata/screenshots
    Doctor(Box<DoctorCmdArgs>),
    /// Parse LCOV, Cobertura XML, and JaCoCo XML coverage reports, enforce thresholds, and emit PR Markdown & CI annotations
    Coverage(Box<CoverageCmdArgs>),
    /// Validate iOS `AppIcon.appiconset` (`Contents.json`, exact PNG pixel dimensions, opaque 1024x1024 marketing icon, missing/orphan files)
    ValidateAppicon {
        /// Path to `AppIcon.appiconset` directory
        path: PathBuf,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Validate iOS `.entitlements` plist against a `.mobileprovision` profile (offline ITMS-90046 / ITMS-90163 preflight)
    ValidateEntitlements {
        /// Path to `.entitlements` plist file (XML or binary `bplist00`)
        #[arg(long)]
        entitlements: PathBuf,

        /// Path to `.mobileprovision` file
        #[arg(long)]
        profile: PathBuf,

        /// Optional app bundle identifier for `$(PRODUCT_BUNDLE_IDENTIFIER)` expansion
        #[arg(long)]
        bundle_id: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Analyze any existing Ruby `Fastfile` for `fastlane-rs` compatibility % and print an actionable migration guide
    Migrate {
        /// Path to existing Ruby `Fastfile`
        fastfile: PathBuf,

        /// Output structured JSON compatibility report
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a clean, parse-verified `fastlane/` project (`Fastfile`, `Appfile`, `*files`, `ExportOptions.plist`, `.env.default`)
    Init {
        /// Target platform (`ios`, `android`, or `cross`)
        #[arg(long, default_value = "cross")]
        platform: String,

        /// Target project directory (defaults to current working directory)
        #[arg(long, default_value = ".")]
        dir: PathBuf,

        /// App bundle identifier / Android package name
        #[arg(long = "app-id")]
        app_id: Option<String>,

        /// Apple Developer Team ID
        #[arg(long = "team-id")]
        team_id: Option<String>,

        /// Overwrite existing files if present
        #[arg(long)]
        force: bool,

        /// Preview generated files without writing to disk
        #[arg(long)]
        dry_run: bool,

        /// Output scaffold plan as JSON
        #[arg(long)]
        json: bool,
    },
    /// Deep offline iOS `.ipa` App Extension (`PlugIns/*.appex`) & ITMS submission preflight (ITMS-90473, ITMS-90362, ITMS-90347, ITMS-90683, ITSAppUsesNonExemptEncryption)
    ValidateIpa {
        /// Path to `.ipa` archive
        path: PathBuf,

        /// Treat missing `ITSAppUsesNonExemptEncryption` / compliance code as a hard error
        #[arg(long)]
        require_export_compliance: bool,

        /// Maximum uncompressed size cap in MiB (default 32 MiB)
        #[arg(long, default_value_t = 32)]
        max_mb: usize,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Parse compiled Android Binary AXML (`AndroidManifest.xml` or `.apk`) and verify Play release blockers (`android:debuggable="true"`, permissions, SDKs)
    InspectAxml {
        /// Path to compiled binary `AndroidManifest.xml` or `.apk` archive
        path: PathBuf,

        /// Minimum required Google Play `targetSdkVersion` (default 34)
        #[arg(long, default_value_t = DEFAULT_MIN_PLAY_TARGET_SDK)]
        min_target_sdk: u32,

        /// Maximum uncompressed size cap in MiB for `.apk` archives (default 32 MiB)
        #[arg(long, default_value_t = 32)]
        max_mb: usize,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Parse TestFlight beta tester CSV (RFC 4180, email validation, deduplication) and optionally bulk-sync via App Store Connect `POST /v1/betaTesters`
    ImportTesters {
        /// Path to CSV file containing beta testers
        csv: PathBuf,

        /// Target TestFlight beta group name (repeatable)
        #[arg(long = "group", value_name = "NAME")]
        groups: Vec<String>,

        /// App bundle identifier (required for live App Store Connect sync)
        #[arg(long)]
        bundle_id: Option<String>,

        /// App Store Connect API base URL (defaults to https://api.appstoreconnect.apple.com)
        #[arg(long)]
        api_base_url: Option<String>,

        /// Path to App Store Connect `.p8` ES256 private key (for live sync)
        #[arg(long)]
        key_file: Option<PathBuf>,

        /// App Store Connect Key ID (`kid`, for live sync)
        #[arg(long)]
        key_id: Option<String>,

        /// App Store Connect Issuer ID (`iss`, for live sync)
        #[arg(long)]
        issuer_id: Option<String>,

        /// Abort if any CSV row has an invalid email
        #[arg(long)]
        fail_on_invalid: bool,

        /// Validate & deduplicate CSV locally without making HTTP requests
        #[arg(long)]
        dry_run: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Decode Android `.aab` Protobuf `AndroidManifest.xml` (`aapt.pb.XmlNode`) & `BundleConfig.pb` and run Play Store release preflight
    InspectAab {
        /// Path to `.aab` Android App Bundle
        path: PathBuf,

        /// Minimum required Google Play `targetSdkVersion` (default 34)
        #[arg(long, default_value_t = DEFAULT_MIN_PLAY_TARGET_SDK)]
        min_target_sdk: u32,

        /// Maximum uncompressed size cap in MiB (default 64 MiB)
        #[arg(long, default_value_t = 64)]
        max_mb: usize,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify `.ipa` Mach-O `LC_UUID`s match accompanying `.dSYM.zip` DWARF binaries per architecture before uploading crash symbols
    VerifyDsym {
        /// Path to `.ipa` archive
        #[arg(long)]
        ipa: PathBuf,

        /// Path to `.dSYM.zip` archive
        #[arg(long)]
        dsym: PathBuf,

        /// Maximum uncompressed size cap in MiB (default 64 MiB)
        #[arg(long, default_value_t = 64)]
        max_mb: usize,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Plan deterministic incremental `deliver` (iOS) or `supply` (Android) metadata & screenshot diff against a remote state JSON snapshot
    DiffMetadata {
        /// Target store platform (`ios` or `android`)
        #[arg(long, default_value = "ios")]
        platform: String,

        /// Path to local Fastlane metadata directory
        #[arg(long)]
        metadata: PathBuf,

        /// Path to remote store snapshot JSON (`{"locales":[...],"screenshots":[...]}`)
        #[arg(long = "remote-json")]
        remote_json: PathBuf,

        /// Schedule deletion of stale remote screenshots not present locally
        #[arg(long)]
        delete_stale: bool,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Compute next SemVer from Conventional Commits, generate grouped Markdown changelog, and optionally emit GitHub/GitLab release JSON payload
    ReleaseNotes {
        /// Current SemVer version (e.g. `1.4.2`)
        #[arg(long = "current-version")]
        current_version: String,

        /// Git repository directory (defaults to `.`)
        #[arg(long, default_value = ".")]
        repo: PathBuf,

        /// Starting git ref (exclusive)
        #[arg(long)]
        from: Option<String>,

        /// Ending git ref (inclusive, defaults to HEAD)
        #[arg(long, default_value = "HEAD")]
        to: String,

        /// Optional prerelease channel (e.g. `rc`, `beta`)
        #[arg(long)]
        prerelease: Option<String>,

        /// Optional release provider payload (`github` or `gitlab`)
        #[arg(long)]
        provider: Option<String>,

        /// Repository slug (`owner/repo` for GitHub, or project path/ID for GitLab)
        #[arg(long = "owner-repo")]
        owner_repo: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// App Store Connect phased release, age rating, encryption declaration & reviewSubmissions lifecycle orchestrator
    ReleaseIos(Box<ReleaseIosCmdArgs>),
    /// Google Play Internal App Sharing upload, `countryAvailability` matrix validation & release-gate rollout orchestrator
    ReleaseAndroid(Box<ReleaseAndroidCmdArgs>),
    /// Audit mobile dependencies (`Package.resolved` v1/v2/v3, `Podfile.lock`, `gradle/libs.versions.toml`, `gradle.lockfile`) for unpinned pins, copyleft licenses & duplicate versions
    AuditDeps {
        /// Project directory to auto-discover mobile lockfiles (defaults to `.`)
        #[arg(long, default_value = ".")]
        path: PathBuf,

        /// Explicit lockfile path(s) (repeatable; overrides auto-discovery)
        #[arg(long = "file", value_name = "PATH")]
        files: Vec<PathBuf>,

        /// Comma-separated denied SPDX licenses or families (e.g. `GPL-3.0-only,AGPL-3.0-only,GPL`)
        #[arg(long = "deny-licenses", value_name = "SPDX_LIST")]
        deny_licenses: Option<String>,

        /// Optional JSON map of package/canonical_id/purl -> SPDX license ID
        #[arg(long = "licenses-json", value_name = "PATH")]
        licenses_json: Option<PathBuf>,

        /// Treat unpinned/branch/dynamic dependencies as warnings instead of errors
        #[arg(long)]
        allow_unpinned: bool,

        /// Fail when a dependency has no known/declared SPDX license
        #[arg(long)]
        fail_on_unknown_license: bool,

        /// Emit native CI annotations (`auto`, `github`, `gitlab`, `gitlab-json`, `bitrise`, `circleci`, `none`)
        #[arg(long, default_value = "none")]
        annotations: String,

        /// Output structured JSON audit report
        #[arg(long)]
        json: bool,
    },
    /// Generate a deterministic CycloneDX 1.5 JSON SBOM (`pkg:swift`, `pkg:cocoapods`, `pkg:maven`) from mobile lockfiles
    Sbom {
        /// Project directory to auto-discover mobile lockfiles (defaults to `.`)
        #[arg(long, default_value = ".")]
        path: PathBuf,

        /// Explicit lockfile path(s) (repeatable; overrides auto-discovery)
        #[arg(long = "file", value_name = "PATH")]
        files: Vec<PathBuf>,

        /// Root mobile application name
        #[arg(long = "app-name", default_value = "mobile-app")]
        app_name: String,

        /// Root mobile application version
        #[arg(long = "app-version", default_value = "1.0.0")]
        app_version: String,

        /// Optional JSON map of package/canonical_id/purl -> SPDX license ID
        #[arg(long = "licenses-json", value_name = "PATH")]
        licenses_json: Option<PathBuf>,

        /// Optional deterministic ISO-8601 timestamp
        #[arg(long)]
        timestamp: Option<String>,

        /// Optional file path to write CycloneDX 1.5 JSON (prints to stdout when omitted)
        #[arg(long, short)]
        output: Option<PathBuf>,

        /// Validate the emitted CycloneDX 1.5 SBOM structure and PURLs before returning
        #[arg(long)]
        validate: bool,
    },
    /// Inspect a complete `.xcarchive` bundle (directory or `.xcarchive.zip`): parent `.app`, `PlugIns/*.appex`, `AppClips`, `Watch`, `dSYMs` `LC_UUID`, `PrivacyInfo.xcprivacy`, and entitlements
    InspectXcarchive(Box<InspectXcarchiveCmdArgs>),
    /// Audit Apple StoreKit 2 `.storekit` JSON configuration (product IDs, subscription groups, offer windows, currency consistency & localizations)
    ValidateStorekit(Box<ValidateStorekitCmdArgs>),
    /// Validate Android Play Feature Delivery multi-module `.aab` (`BundleConfig.pb`, `dist:delivery`, ABI/density/language splits & Play size budgets)
    ValidateAab(Box<ValidateAabCmdArgs>),
    /// Generate deterministic, pinned-action, secret-safe CI/CD workflows from a project `Fastfile`
    CiGen(Box<CiGenCmdArgs>),
    /// Parse a binary `.mobileprovision` CMS/PKCS#7 profile and cross-verify it against `.xcarchive`, `Info.plist`, `.entitlements`, and target distribution channel
    ValidateSigning(Box<ValidateSigningCmdArgs>),
    /// Native pure-Rust PNG/JPEG App Store Connect & Google Play screenshot preflight validator
    ValidateScreenshots(Box<ValidateScreenshotsCmdArgs>),
    /// Manage & evaluate deterministic staged release trains (`1% -> 5% -> 20% -> 50% -> 100%`) with signed JSON audit trails
    Train {
        #[command(subcommand)]
        action: TrainSubcommand,
    },
    /// Deep binary `.ipa` preflight inspector (`Info.plist`, CMS `embedded.mobileprovision`, `Frameworks/`, `PlugIns/*.appex`, Mach-O slices, `PrivacyInfo.xcprivacy`, compressed vs uncompressed size breakdown)
    InspectIpa {
        /// Path to `.ipa` archive
        path: PathBuf,
        /// Maximum uncompressed size cap in MiB (default 128 MiB)
        #[arg(long, default_value_t = 128)]
        max_mb: usize,
        /// Output full structured JSON report
        #[arg(long)]
        json: bool,
    },
    /// Deep binary `.apk` preflight inspector (compiled binary AXML `AndroidManifest.xml`, `lib/<abi>/*.so` ABI inventory, v1 JAR & v2/v3 APK Signing Block detection, minSdk/targetSdk/permissions & size breakdown)
    InspectApk {
        /// Path to `.apk` archive
        path: PathBuf,
        /// Minimum required Google Play `targetSdkVersion` (default 34)
        #[arg(long, default_value_t = DEFAULT_MIN_PLAY_TARGET_SDK)]
        min_target_sdk: u32,
        /// Maximum uncompressed size cap in MiB (default 128 MiB)
        #[arg(long, default_value_t = 128)]
        max_mb: usize,
        /// Output full structured JSON report
        #[arg(long)]
        json: bool,
    },
    /// Release-to-release binary diff gate (`<old.ipa|.apk|.aab>` vs `<new.ipa|.apk|.aab>`) checking size delta by component, newly added dangerous permissions, changed minSdk/MinimumOSVersion & dropped ABIs
    DiffBuilds(Box<DiffBuildsCmdArgs>),
    /// Pure-Rust ProGuard / R8 `mapping.txt` parser and deterministic Android crash stack-trace retracer (including inline frame chains)
    Retrace(Box<RetraceCmdArgs>),
    /// Unified OASIS SARIF 2.1.0 mobile store-rejection & security auditor across signing, privacy manifest, dependencies, StoreKit, screenshots, localization, deep-links & binary `.ipa`/`.apk`/`.aab` artifacts
    Audit(Box<AuditCmdArgs>),
    /// Audit iOS `.xcstrings`/`.strings`/`.stringsdict` and Android `res/values*/strings.xml` for missing keys, runtime-crashing printf format specifier mismatches, duplicate keys, empty translations & store metadata char limits (with SARIF 2.1.0 output)
    ValidateL10n(Box<ValidateL10nCmdArgs>),
    /// Export iOS `.xcstrings`/`.strings`/`.stringsdict` or Android `strings.xml` localizations as deterministic OASIS XLIFF 1.2 XML bundles for translators
    ExportXliff(Box<ExportXliffCmdArgs>),
    /// Validate Apple Universal Links (`apple-app-site-association` v1/v2) & Android App Links (`assetlinks.json`), cross-checked against `.mobileprovision`/`Info.plist`/`.entitlements` and `AndroidManifest.xml`, with `--test-url` route simulation
    ValidateDeeplinks(Box<ValidateDeeplinksCmdArgs>),
}

#[derive(Debug, Args)]
struct DoctorCmdArgs {
    /// Project root directory (defaults to current working directory)
    #[arg(long, default_value = ".")]
    path: PathBuf,
    /// Explicit Fastfile path
    #[arg(long)]
    fastfile: Option<PathBuf>,
    /// Explicit `.xcodeproj` or `project.pbxproj` path
    #[arg(long)]
    pbxproj: Option<PathBuf>,
    /// Explicit `Info.plist` path
    #[arg(long)]
    info_plist: Option<PathBuf>,
    /// Explicit `PrivacyInfo.xcprivacy` path
    #[arg(long)]
    privacy_manifest: Option<PathBuf>,
    /// Explicit `ExportOptions.plist` path
    #[arg(long)]
    export_options: Option<PathBuf>,
    /// Explicit `build.gradle` or `build.gradle.kts` path
    #[arg(long)]
    gradle: Option<PathBuf>,
    /// Explicit X.509 signing certificate (`.cer` DER or `.pem`)
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Explicit `.mobileprovision` file
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Explicit `.entitlements` plist file (validated against `--profile`)
    #[arg(long)]
    entitlements: Option<PathBuf>,
    /// Explicit `AppIcon.appiconset` directory
    #[arg(long)]
    app_icon: Option<PathBuf>,
    /// Explicit `.apk` or `.aab` archive for `META-INF/MANIFEST.MF` + AXML/Protobuf verification
    #[arg(long)]
    archive: Option<PathBuf>,
    /// Explicit `.ipa` archive for PlugIns/.appex ITMS preflight
    #[arg(long)]
    ipa: Option<PathBuf>,
    /// Explicit `.dSYM.zip` archive for Mach-O `LC_UUID` verification against `--ipa` or `--archive`
    #[arg(long)]
    dsym: Option<PathBuf>,
    /// Expected iOS bundle identifier for signing verification
    #[arg(long)]
    bundle_id: Option<String>,
    /// Expected Apple Developer Team ID
    #[arg(long)]
    team_id: Option<String>,
    /// Minimum required Google Play `targetSdk` version (default 34)
    #[arg(long, default_value_t = DEFAULT_MIN_PLAY_TARGET_SDK)]
    min_target_sdk: u32,
    /// Emit native CI annotations (`auto`, `github`, `gitlab`, `gitlab-json`, `bitrise`, `circleci`, `none`)
    #[arg(long, default_value = "none")]
    annotations: String,
    /// Output full structured JSON report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CoverageCmdArgs {
    /// One or more coverage report files (`lcov.info`, `cobertura.xml`, `jacoco.xml`)
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Explicit format (`auto`, `lcov`, `cobertura`, `jacoco`)
    #[arg(long, default_value = "auto")]
    format: String,
    /// Minimum aggregate line coverage percentage (e.g. 80 or 82.5)
    #[arg(long = "min-coverage", value_name = "PCT")]
    min_coverage: Option<String>,
    /// Minimum aggregate branch coverage percentage
    #[arg(long = "min-branch-coverage", value_name = "PCT")]
    min_branch_coverage: Option<String>,
    /// Minimum aggregate function coverage percentage
    #[arg(long = "min-function-coverage", value_name = "PCT")]
    min_function_coverage: Option<String>,
    /// Minimum line coverage percentage for every individual file
    #[arg(long = "min-file-coverage", value_name = "PCT")]
    min_file_coverage: Option<String>,
    /// Per-glob minimum coverage rule (`GLOB=PCT`, repeatable, e.g. `src/payments/*=95`)
    #[arg(long = "file-threshold", value_name = "GLOB=PCT")]
    file_thresholds: Vec<String>,
    /// Ignore files matching glob pattern (repeatable, e.g. `**/Generated/**`)
    #[arg(long = "ignore", value_name = "GLOB")]
    ignore: Vec<String>,
    /// Print Markdown PR summary table to stdout
    #[arg(long)]
    markdown: bool,
    /// Write Markdown PR summary table to file
    #[arg(long = "markdown-out", value_name = "PATH")]
    markdown_out: Option<PathBuf>,
    /// Emit native CI annotations (`auto`, `github`, `gitlab`, `gitlab-json`, `bitrise`, `circleci`, `none`)
    #[arg(long, default_value = "none")]
    annotations: String,
    /// Output structured JSON coverage gate report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseIosCmdArgs {
    /// App Store Connect API base URL (defaults to https://api.appstoreconnect.apple.com)
    #[arg(long)]
    api_base_url: Option<String>,
    /// App Store Connect bearer JWT token (alternative to `--key-file` signing)
    #[arg(long)]
    token: Option<String>,
    /// Path to App Store Connect `.p8` ES256 private key
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// App Store Connect Key ID (`kid`)
    #[arg(long)]
    key_id: Option<String>,
    /// App Store Connect Issuer ID (`iss`)
    #[arg(long)]
    issuer_id: Option<String>,
    /// App Store Connect App ID
    #[arg(long)]
    app_id: Option<String>,
    /// App Store Version ID
    #[arg(long)]
    version_id: Option<String>,
    /// Optional Build ID to attach encryption declaration
    #[arg(long)]
    build_id: Option<String>,
    /// Phased release action (`active`, `inactive`, `pause`, `resume`, `complete`, `delete`)
    #[arg(long)]
    phased_release: Option<String>,
    /// Existing `appStoreVersionPhasedReleases` ID (for `pause`, `resume`, `complete`, `delete`)
    #[arg(long)]
    phased_release_id: Option<String>,
    /// Age rating declaration JSON file (`AgeRatingDeclarationSpec`)
    #[arg(long)]
    age_rating_json: Option<PathBuf>,
    /// Existing `ageRatingDeclarations` ID to PATCH
    #[arg(long)]
    age_rating_id: Option<String>,
    /// App encryption declaration JSON file (`AppEncryptionDeclarationSpec`)
    #[arg(long)]
    encryption_json: Option<PathBuf>,
    /// Submit for App Review via `reviewSubmissions` and poll state machine
    #[arg(long)]
    submit_review: bool,
    /// Cancel an in-flight `reviewSubmissions` ID
    #[arg(long)]
    cancel_submission: Option<String>,
    /// Maximum `GET /v1/reviewSubmissions/{id}` polls (default 16)
    #[arg(long, default_value_t = 16)]
    max_polls: usize,
    /// Optional release-gate policy+metrics JSON (`{"policy":{...},"metrics":{...}}`)
    #[arg(long)]
    gate_json: Option<PathBuf>,
    /// Validate age rating / release gate locally without making HTTP calls
    #[arg(long)]
    dry_run: bool,
    /// Output structured JSON report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseAndroidCmdArgs {
    /// Google Play API base URL (defaults to https://androidpublisher.googleapis.com)
    #[arg(long)]
    api_base_url: Option<String>,
    /// OAuth2 Bearer access token
    #[arg(long)]
    token: Option<String>,
    /// Android application package name (e.g. `com.example.app`)
    #[arg(long)]
    package_name: String,
    /// Target Play track (`production`, `beta`, `alpha`, `internal`)
    #[arg(long, default_value = "production")]
    track: String,
    /// Optional `.aab` or `.apk` path to upload to Play Internal App Sharing (`internalappsharingartifacts`)
    #[arg(long)]
    internal_sharing_artifact: Option<PathBuf>,
    /// Version code to release on `--track`
    #[arg(long)]
    version_code: Option<i64>,
    /// Optional staged rollout user fraction (`0.0`..`1.0`, e.g. `0.1`)
    #[arg(long)]
    user_fraction: Option<f64>,
    /// Comma-separated ISO 3166-1 alpha-2 country codes for `countryTargeting` (e.g. `US,FR,DE`)
    #[arg(long)]
    countries: Option<String>,
    /// Include `restOfWorld` in `countryTargeting`
    #[arg(long)]
    rest_of_world: bool,
    /// Offline `countryAvailability` JSON snapshot (for `--dry-run` validation)
    #[arg(long)]
    availability_json: Option<PathBuf>,
    /// Optional release-gate policy+metrics JSON (`{"policy":{...},"metrics":{...}}`)
    #[arg(long)]
    gate_json: Option<PathBuf>,
    /// Validate country matrix & release gate locally without making HTTP calls
    #[arg(long)]
    dry_run: bool,
    /// Output structured JSON report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct InspectXcarchiveCmdArgs {
    /// Path to `.xcarchive` directory or zipped `.xcarchive.zip`
    path: PathBuf,
    /// Do not fail when an embedded `.appex` omits `PrivacyInfo.xcprivacy`
    #[arg(long)]
    no_require_appex_privacy: bool,
    /// Do not fail when `dSYMs/` is missing a matching `LC_UUID`
    #[arg(long)]
    no_require_dsym: bool,
    /// Allow `get-task-allow=true` in archive entitlements (e.g., dev builds)
    #[arg(long)]
    allow_get_task_allow: bool,
    /// Maximum uncompressed size cap in MiB when reading `.xcarchive.zip` (default 128 MiB)
    #[arg(long, default_value_t = 128)]
    max_mb: usize,
    /// Output full structured JSON report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ValidateStorekitCmdArgs {
    /// Path to `.storekit` JSON configuration file
    path: PathBuf,
    /// Comma-separated required locale tags (e.g. `en_US,fr_FR`)
    #[arg(long = "required-locales")]
    required_locales: Option<String>,
    /// Optional expected currency code/symbol (e.g. `USD`, `EUR`)
    #[arg(long = "expected-currency")]
    expected_currency: Option<String>,
    /// Output structured JSON audit report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ValidateAabCmdArgs {
    /// Path to `.aab` Android App Bundle
    path: PathBuf,
    /// Maximum allowed `base` module download budget in MiB (default 150 MiB)
    #[arg(long = "max-base-mb")]
    max_base_mb: Option<f64>,
    /// Maximum allowed total install-time (`base` + `install-time`/`conditional`) budget in MiB (default 200 MiB)
    #[arg(long = "max-install-time-mb")]
    max_install_time_mb: Option<f64>,
    /// Minimum required Google Play `targetSdkVersion` (default 34)
    #[arg(long, default_value_t = DEFAULT_MIN_PLAY_TARGET_SDK)]
    min_target_sdk: u32,
    /// Treat disabled ABI, density, or language splits as hard errors
    #[arg(long)]
    require_splits: bool,
    /// Maximum uncompressed ZIP inspection cap in MiB (default 256 MiB)
    #[arg(long, default_value_t = 256)]
    max_mb: usize,
    /// Output structured JSON report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CiGenCmdArgs {
    /// Target CI/CD provider (`github`, `gitlab`, or `bitrise`)
    #[arg(long)]
    provider: String,
    /// Path to `Fastfile` (defaults to `./fastlane/Fastfile` or `./Fastfile`)
    #[arg(long)]
    fastfile: Option<PathBuf>,
    /// Default git branch name (default `main`)
    #[arg(long, default_value = "main")]
    default_branch: String,
    /// Workflow display name (default `Mobile CI/CD`)
    #[arg(long, default_value = "Mobile CI/CD")]
    workflow_name: String,
    /// Pinned Xcode version for iOS jobs (default `16.2`)
    #[arg(long, default_value = "16.2")]
    xcode_version: String,
    /// Pinned Java version for Android jobs (default `17`)
    #[arg(long, default_value = "17")]
    java_version: String,
    /// Optional file path to write generated YAML (prints to stdout when omitted)
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Output structured JSON result (including YAML, secrets, pinned actions & cache keys)
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ValidateSigningCmdArgs {
    /// Path to binary `.mobileprovision` file (optional if `--xcarchive` contains `embedded.mobileprovision`)
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Target distribution channel (`app-store`, `ad-hoc`, `development`, or `enterprise`)
    #[arg(long, default_value = "app-store")]
    channel: String,
    /// Optional `.xcarchive` directory or `.xcarchive.zip` to cross-check bundle ID, Team ID, and entitlements
    #[arg(long)]
    xcarchive: Option<PathBuf>,
    /// Optional `Info.plist` (XML or binary `bplist00`) to cross-check `CFBundleIdentifier`
    #[arg(long)]
    info_plist: Option<PathBuf>,
    /// Optional `.entitlements` or `.xcent` file to cross-check against profile entitlements
    #[arg(long)]
    entitlements: Option<PathBuf>,
    /// Expected `CFBundleIdentifier`
    #[arg(long)]
    bundle_id: Option<String>,
    /// Expected Apple Developer Team ID
    #[arg(long)]
    team_id: Option<String>,
    /// Required device UDID for `ad-hoc` or `development` profiles (repeatable)
    #[arg(long = "device-udid")]
    device_udids: Vec<String>,
    /// Required `aps-environment` (`production` or `development`)
    #[arg(long = "aps-env")]
    aps_env: Option<String>,
    /// Required associated domains (repeatable, e.g. `applinks:example.com`)
    #[arg(long = "associated-domain")]
    associated_domains: Vec<String>,
    /// Required application groups (repeatable, e.g. `group.com.example.shared`)
    #[arg(long = "app-group")]
    app_groups: Vec<String>,
    /// Required keychain access groups (repeatable)
    #[arg(long = "keychain-group")]
    keychain_groups: Vec<String>,
    /// Expected signing certificate SHA-1 or SHA-256 hex thumbprint
    #[arg(long = "cert-thumbprint")]
    cert_thumbprint: Option<String>,
    /// Reject wildcard provisioning profiles (`com.example.*` / `*`)
    #[arg(long)]
    require_explicit_app_id: bool,
    /// Expiry warning threshold in days (default 30)
    #[arg(long, default_value_t = DEFAULT_EXPIRY_WARNING_DAYS)]
    expiry_warning_days: u32,
    /// Deterministic UTC Unix timestamp override for expiry checks
    #[arg(long)]
    now_unix: Option<i64>,
    /// Output full structured JSON report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ValidateScreenshotsCmdArgs {
    /// Target store platform (`ios` or `android`)
    #[arg(long, default_value = "ios")]
    platform: String,
    /// Path to screenshots directory (e.g. `fastlane/screenshots` or `fastlane/metadata/android`)
    dir: PathBuf,
    /// Comma-separated required locales (e.g. `en-US,fr-FR,ja-JP`)
    #[arg(long = "required-locales")]
    required_locales: Option<String>,
    /// Comma-separated required display slots (e.g. `APP_IPHONE_69,APP_IPAD_PRO_3GEN_129`)
    #[arg(long = "required-slots")]
    required_slots: Option<String>,
    /// Minimum valid screenshots required per locale
    #[arg(long = "min-per-locale")]
    min_per_locale: Option<usize>,
    /// Require a valid `1024x500` opaque Google Play `featureGraphic` per locale
    #[arg(long)]
    require_feature_graphic: bool,
    /// Require a valid app icon (`1024x1024` opaque PNG on iOS, `512x512` PNG on Android) per locale
    #[arg(long)]
    require_icon: bool,
    /// Relax Google Play aspect ratio cap from `16:9`–`9:16` to `2:1`
    #[arg(long)]
    allow_play_2_to_1: bool,
    /// Output full structured JSON report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum TrainSubcommand {
    /// Initialize a new staged release-train state JSON file
    Init {
        /// Unique release train identifier (e.g. `ios-2.4.0-train`)
        #[arg(long)]
        train_id: String,
        /// Target platform (`ios` or `android`)
        #[arg(long, default_value = "ios")]
        platform: String,
        /// Release marketing version (e.g. `2.4.0`)
        #[arg(long)]
        version: String,
        /// Build number / versionCode (e.g. `240`)
        #[arg(long)]
        build: String,
        /// Comma-separated ascending rollout stage percentages ending in 100 (default `1,5,20,50,100`)
        #[arg(long)]
        stages: Option<String>,
        /// Start immediately at stage 0 (e.g. `1%`) instead of `PENDING`
        #[arg(long)]
        start: bool,
        /// Output JSON file path (prints to stdout when omitted)
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Evaluate telemetry against a release-train state file, update rollout stage, and append a signed audit entry
    Evaluate {
        /// Path to release-train state JSON file
        #[arg(long)]
        state: PathBuf,
        /// Path to telemetry snapshot JSON file
        #[arg(long)]
        telemetry: PathBuf,
        /// HMAC-SHA256 signing secret (or set `RELEASE_TRAIN_SIGNING_KEY` env var)
        #[arg(long)]
        signing_key: Option<String>,
        /// Path to ES256 PKCS#8 `.p8` private key PEM for ECDSA audit signing
        #[arg(long)]
        es256_key_file: Option<PathBuf>,
        /// Output path for updated release-train state JSON
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Output structured JSON evaluation report
        #[arg(long)]
        json: bool,
    },
    /// Verify the hash-chain and cryptographic signatures of a release-train audit trail JSON file
    VerifyAudit {
        /// Path to release-train state JSON file
        state: PathBuf,
        /// HMAC-SHA256 signing secret (or set `RELEASE_TRAIN_SIGNING_KEY` env var)
        #[arg(long)]
        signing_key: Option<String>,
        /// Path to ES256 SPKI `.pem` public key for ECDSA verification
        #[arg(long)]
        es256_pub_file: Option<PathBuf>,
        /// Output structured JSON verification report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct DiffBuildsCmdArgs {
    /// Path to baseline (old) `.ipa`, `.apk`, or `.aab` archive
    old_build: PathBuf,
    /// Path to candidate (new) `.ipa`, `.apk`, or `.aab` archive
    new_build: PathBuf,
    /// Maximum allowed archive size growth in MiB (fails gate when exceeded)
    #[arg(long = "max-size-delta-mb")]
    max_size_delta_mb: Option<f64>,
    /// Downgrade newly added dangerous permissions from error to warning
    #[arg(long)]
    allow_new_dangerous_permissions: bool,
    /// Downgrade dropped CPU architectures / ABIs from error to warning
    #[arg(long)]
    allow_dropped_abis: bool,
    /// Treat `minSdkVersion` / `MinimumOSVersion` changes as hard errors
    #[arg(long)]
    fail_on_min_os_bump: bool,
    /// Maximum uncompressed ZIP inspection cap in MiB (default 256 MiB)
    #[arg(long, default_value_t = 256)]
    max_mb: usize,
    /// Output full structured JSON diff report
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RetraceCmdArgs {
    /// Path to ProGuard / R8 `mapping.txt` file
    #[arg(long)]
    mapping: PathBuf,
    /// Path to obfuscated crash stack trace file (reads stdin when omitted)
    #[arg(long)]
    trace: Option<PathBuf>,
    /// Optional output file path for retraced stack trace text or JSON
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Output full structured JSON retrace report (including expanded inline frames)
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AuditCmdArgs {
    /// Output format (`sarif`, `json`, or `text`; default `sarif`)
    #[arg(long, default_value = "sarif")]
    format: String,
    /// Optional file path to write the rendered SARIF/JSON/text report
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Project root directory for relative SARIF artifact URIs (default `.`)
    #[arg(long, default_value = ".")]
    path: PathBuf,
    /// Optional `.mobileprovision` CMS profile for signing-matrix audit
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Target iOS distribution channel (`app-store`, `ad-hoc`, `development`, `enterprise`)
    #[arg(long, default_value = "app-store")]
    channel: String,
    /// Expected `CFBundleIdentifier` for signing-matrix audit
    #[arg(long)]
    bundle_id: Option<String>,
    /// Expected Apple Developer Team ID for signing-matrix audit
    #[arg(long)]
    team_id: Option<String>,
    /// Optional `PrivacyInfo.xcprivacy` file to validate
    #[arg(long)]
    privacy_manifest: Option<PathBuf>,
    /// Optional directory to auto-discover mobile lockfiles (`Package.resolved`, `Podfile.lock`, Gradle)
    #[arg(long)]
    deps_dir: Option<PathBuf>,
    /// Explicit mobile lockfile path(s) to audit (repeatable)
    #[arg(long = "deps-file")]
    deps_files: Vec<PathBuf>,
    /// Comma-separated denied SPDX licenses/families (e.g. `GPL-3.0-only,AGPL-3.0-only`)
    #[arg(long)]
    deny_licenses: Option<String>,
    /// Optional StoreKit 2 `.storekit` JSON config path
    #[arg(long)]
    storekit: Option<PathBuf>,
    /// Optional iOS screenshots directory (`fastlane/screenshots`)
    #[arg(long)]
    ios_screenshots: Option<PathBuf>,
    /// Optional Android screenshots directory (`fastlane/metadata/android`)
    #[arg(long)]
    android_screenshots: Option<PathBuf>,
    /// Optional `.ipa` binary archive to preflight
    #[arg(long)]
    ipa: Option<PathBuf>,
    /// Optional `.apk` binary archive to preflight
    #[arg(long)]
    apk: Option<PathBuf>,
    /// Optional `.aab` Play Feature Delivery bundle to validate
    #[arg(long)]
    aab: Option<PathBuf>,
    /// Optional baseline build archive for `diff-builds` regression check
    #[arg(long)]
    old_build: Option<PathBuf>,
    /// Optional candidate build archive for `diff-builds` regression check
    #[arg(long)]
    new_build: Option<PathBuf>,
    /// Maximum allowed build size delta in MiB when `--old-build` & `--new-build` are supplied
    #[arg(long = "max-size-delta-mb")]
    max_size_delta_mb: Option<f64>,
    /// Optional localization directory/file (`.xcstrings`, `.strings`, `.stringsdict`, `strings.xml`)
    #[arg(long)]
    l10n: Option<PathBuf>,
    /// Optional Apple `apple-app-site-association` file to validate in unified audit
    #[arg(long)]
    aasa: Option<PathBuf>,
    /// Optional Android `assetlinks.json` file to validate in unified audit
    #[arg(long)]
    assetlinks: Option<PathBuf>,
    /// Minimum required Google Play `targetSdkVersion` (default 34)
    #[arg(long, default_value_t = DEFAULT_MIN_PLAY_TARGET_SDK)]
    min_target_sdk: u32,
    /// Maximum uncompressed ZIP inspection cap in MiB (default 256 MiB)
    #[arg(long, default_value_t = 256)]
    max_mb: usize,
    /// Treat warnings as audit failure (non-zero exit code)
    #[arg(long)]
    fail_on_warnings: bool,
}

#[derive(Debug, Args)]
struct ValidateL10nCmdArgs {
    /// Directory or file containing `.xcstrings`, `.strings`, `.stringsdict`, or `res/values*/strings.xml`
    #[arg(long)]
    path: Option<PathBuf>,
    /// Explicit localization file path(s) to audit (repeatable)
    #[arg(long = "file")]
    files: Vec<PathBuf>,
    /// Override source/base locale (default: `.xcstrings` `sourceLanguage` or `en`)
    #[arg(long)]
    source_locale: Option<String>,
    /// Comma-separated required target locales (e.g. `fr,de,ja`)
    #[arg(long)]
    required_locales: Option<String>,
    /// Optional iOS `fastlane/metadata` directory for App Store char-limit validation (`30`/`100`/`170`/`4000`)
    #[arg(long)]
    ios_metadata: Option<PathBuf>,
    /// Optional Android `fastlane/metadata/android` directory for Play char-limit validation (`30`/`80`/`500`/`4000`)
    #[arg(long)]
    android_metadata: Option<PathBuf>,
    /// Repeatable custom per-key max Unicode character limits (`KEY=MAX_CHARS`)
    #[arg(long = "max-len")]
    max_lens: Vec<String>,
    /// Output format (`text`, `json`, or `sarif`; default `text`)
    #[arg(long, default_value = "text")]
    format: String,
    /// Shorthand for `--format json`
    #[arg(long)]
    json: bool,
    /// Optional output file path for SARIF/JSON/text diagnostics
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Treat warnings as failure
    #[arg(long)]
    fail_on_warnings: bool,
}

#[derive(Debug, Args)]
struct ExportXliffCmdArgs {
    /// Directory or file containing `.xcstrings`, `.strings`, `.stringsdict`, or `res/values*/strings.xml`
    #[arg(long)]
    path: Option<PathBuf>,
    /// Explicit localization file path(s) to include (repeatable)
    #[arg(long = "file")]
    files: Vec<PathBuf>,
    /// Source language (defaults to catalog `sourceLanguage` or `en`)
    #[arg(long)]
    source_locale: Option<String>,
    /// Target language for exported XLIFF 1.2 `<file target-language="...">`
    #[arg(long)]
    target_locale: String,
    /// Export only missing or untranslated keys for translators
    #[arg(long)]
    untranslated_only: bool,
    /// Optional output `.xliff` file path (prints XML to stdout when omitted)
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Print structured JSON export summary instead of raw XML
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ValidateDeeplinksCmdArgs {
    /// Path to Apple `apple-app-site-association` (AASA) JSON file
    #[arg(long)]
    aasa: Option<PathBuf>,
    /// Path to Android `.well-known/assetlinks.json` file
    #[arg(long)]
    assetlinks: Option<PathBuf>,
    /// Optional iOS `.mobileprovision` CMS profile for TeamID & `applinks:` entitlement cross-check
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Optional iOS `.entitlements` plist for `com.apple.developer.associated-domains` cross-check
    #[arg(long)]
    entitlements: Option<PathBuf>,
    /// Optional iOS `Info.plist` for `CFBundleIdentifier` cross-check
    #[arg(long)]
    info_plist: Option<PathBuf>,
    /// Optional Android `AndroidManifest.xml` for `android:autoVerify="true"` intent-filter cross-check
    #[arg(long)]
    android_manifest: Option<PathBuf>,
    /// Expected Apple Developer Team ID (10 chars)
    #[arg(long)]
    team_id: Option<String>,
    /// Expected iOS `CFBundleIdentifier`
    #[arg(long)]
    bundle_id: Option<String>,
    /// Expected Android `package_name` / `applicationId`
    #[arg(long)]
    package_name: Option<String>,
    /// Expected deep-link domain host(s) to cross-check (repeatable, e.g. `--domain example.test`)
    #[arg(long = "domain")]
    domains: Vec<String>,
    /// Expected Android signing certificate SHA-256 fingerprint(s) (repeatable)
    #[arg(long = "cert-sha256")]
    cert_sha256: Vec<String>,
    /// Simulate deep-link route matching for URL(s) (repeatable, e.g. `--test-url https://example.test/items/42`)
    #[arg(long = "test-url")]
    test_urls: Vec<String>,
    /// Output format (`text`, `json`, or `sarif`; default `text`)
    #[arg(long, default_value = "text")]
    format: String,
    /// Shorthand for `--format json`
    #[arg(long)]
    json: bool,
    /// Optional file path to write rendered output
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Treat warnings as failure
    #[arg(long)]
    fail_on_warnings: bool,
}

fn resolve_fastfile_path(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let candidates = [
        PathBuf::from("fastlane/Fastfile"),
        PathBuf::from("Fastfile"),
    ];
    for c in candidates {
        if c.exists() {
            return Ok(c);
        }
    }
    Err(
        "Fastfile not found (checked ./fastlane/Fastfile and ./Fastfile); pass --fastfile <path>"
            .to_string(),
    )
}

fn parse_kv_pairs(items: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for raw in items {
        let pair = raw
            .split_once('=')
            .or_else(|| raw.split_once(':'))
            .ok_or_else(|| format!("expected KEY=VAL pair, got '{raw}'"))?;
        map.insert(pair.0.to_string(), pair.1.to_string());
    }
    Ok(map)
}

fn split_env_args(items: &[String]) -> (Vec<String>, BTreeMap<String, String>) {
    let mut flavors = Vec::new();
    let mut overrides = BTreeMap::new();
    for raw in items {
        if let Some((k, v)) = raw.split_once('=') {
            overrides.insert(k.to_string(), v.to_string());
        } else {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    flavors.push(trimmed.to_string());
                }
            }
        }
    }
    (flavors, overrides)
}

fn parse_version_update(raw: &str) -> VersionUpdate {
    match raw {
        "patch" => VersionUpdate::Bump(VersionBumpKind::Patch),
        "minor" => VersionUpdate::Bump(VersionBumpKind::Minor),
        "major" => VersionUpdate::Bump(VersionBumpKind::Major),
        other => VersionUpdate::Set(other.to_string()),
    }
}

fn resolve_passphrase(explicit: Option<String>) -> Result<String, String> {
    explicit
        .or_else(|| std::env::var("MATCH_PASSWORD").ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing passphrase: pass --passphrase or set MATCH_PASSWORD".to_string())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn run(cli: Cli) -> Result<(), String> {
    if cli.info {
        println!(
            "fastlane-rs v{} targeting compatibility with fastlane/fastlane (Ruby)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    match cli.command {
        Some(Command::Lanes {
            fastfile,
            graph,
            format,
            json,
        }) => {
            let path = resolve_fastfile_path(fastfile.as_deref())?;
            let work_dir = path.parent().map(Path::to_path_buf);
            let parsed = if let (Some(dir), Some(file_name)) = (
                work_dir.as_ref().filter(|d| !d.as_os_str().is_empty()),
                path.file_name().and_then(|s| s.to_str()),
            ) {
                load_fastfile_with_imports(dir, file_name).map_err(|e| e.to_string())?
            } else {
                let src = fs::read_to_string(&path)
                    .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
                parse_fastfile(&src).map_err(|e| e.to_string())?
            };

            if graph {
                let cg = analyze_fastfile_call_graph(&parsed);
                let fmt = if json { "json" } else { format.as_str() };
                match fmt {
                    "json" => {
                        let out = serde_json::to_string_pretty(&cg).map_err(|e| e.to_string())?;
                        println!("{out}");
                    }
                    "dot" => {
                        print!("{}", format_call_graph_dot(&cg));
                    }
                    other => {
                        return Err(format!(
                            "unsupported --format '{other}' for `lanes --graph` (expected `dot` or `json`)"
                        ));
                    }
                }
                return Ok(());
            }

            let lanes = list_lanes(&parsed);

            if json {
                let out = serde_json::to_string_pretty(&lanes).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                if let Some(ref dp) = parsed.default_platform {
                    println!("Default platform: {dp}");
                }
                let mut current_platform: Option<Option<String>> = None;
                for lane in &lanes {
                    if current_platform.as_ref() != Some(&lane.platform) {
                        let header = lane.platform.as_deref().unwrap_or("default");
                        println!("\n[{header}]");
                        current_platform = Some(lane.platform.clone());
                    }
                    let vis = if lane.is_private { " (private)" } else { "" };
                    match lane.description {
                        Some(ref desc) => println!("  - {}{vis}: {desc}", lane.name),
                        None => println!("  - {}{vis}", lane.name),
                    }
                }
            }
            Ok(())
        }
        Some(Command::BumpPlist {
            path,
            build_number,
            version,
            dry_run,
        }) => {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            let bn_update = if build_number == "increment" {
                BuildNumberUpdate::Increment
            } else {
                BuildNumberUpdate::Set(build_number)
            };
            let ver_update = version.as_deref().map(parse_version_update);
            let res =
                bump_plist(&content, Some(bn_update), ver_update).map_err(|e| e.to_string())?;
            if !dry_run {
                fs::write(&path, &res.content)
                    .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
            }
            println!(
                "Updated {}: build {:?} -> {:?}, version {:?} -> {:?}",
                path.display(),
                res.old_build_number,
                res.new_build_number,
                res.old_version,
                res.new_version
            );
            Ok(())
        }
        Some(Command::BumpGradle {
            path,
            version_code,
            version_name,
            dry_run,
        }) => {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            let vc_update = if version_code == "increment" {
                VersionCodeUpdate::Increment
            } else {
                let parsed = version_code
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --version-code '{version_code}'"))?;
                VersionCodeUpdate::Set(parsed)
            };
            let vn_update = version_name.as_deref().map(parse_version_update);
            let res =
                bump_gradle(&content, Some(vc_update), vn_update).map_err(|e| e.to_string())?;
            if !dry_run {
                fs::write(&path, &res.content)
                    .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
            }
            println!(
                "Updated {}: versionCode {:?} -> {:?}, versionName {:?} -> {:?}",
                path.display(),
                res.old_version_code,
                res.new_version_code,
                res.old_version_name,
                res.new_version_name
            );
            Ok(())
        }
        Some(Command::MatchEncrypt {
            input,
            output,
            passphrase,
            legacy_md5,
            base64,
        }) => {
            let pass = resolve_passphrase(passphrase)?;
            let plaintext =
                fs::read(&input).map_err(|e| format!("failed reading {}: {e}", input.display()))?;
            let kdf = if legacy_md5 {
                OpenSslKdf::EvpBytesToKeyMd5
            } else {
                OpenSslKdf::default()
            };
            if base64 {
                let encoded =
                    encrypt_openssl_base64(&plaintext, &pass, kdf).map_err(|e| e.to_string())?;
                fs::write(&output, encoded)
                    .map_err(|e| format!("failed writing {}: {e}", output.display()))?;
            } else {
                let raw = encrypt_openssl_raw(&plaintext, &pass, kdf).map_err(|e| e.to_string())?;
                fs::write(&output, raw)
                    .map_err(|e| format!("failed writing {}: {e}", output.display()))?;
            }
            println!("Encrypted {} -> {}", input.display(), output.display());
            Ok(())
        }
        Some(Command::MatchDecrypt {
            input,
            output,
            passphrase,
        }) => {
            let pass = resolve_passphrase(passphrase)?;
            let data =
                fs::read(&input).map_err(|e| format!("failed reading {}: {e}", input.display()))?;
            let dec = decrypt_match_file_auto(&data, &pass).map_err(|e| e.to_string())?;
            fs::write(&output, &dec.plaintext)
                .map_err(|e| format!("failed writing {}: {e}", output.display()))?;
            println!(
                "Decrypted {} -> {} ({} bytes, kdf={:?}, base64={})",
                input.display(),
                output.display(),
                dec.plaintext.len(),
                dec.kdf,
                dec.was_base64
            );
            Ok(())
        }
        Some(Command::InspectProfile { path, json }) => {
            let bytes =
                fs::read(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            let profile = parse_mobileprovision(&bytes).map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&profile).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!("UUID: {}", profile.uuid);
                println!("Name: {}", profile.name);
                println!("AppIDName: {}", profile.app_id_name);
                println!("Type: {:?}", profile.profile_type);
                println!("TeamIdentifier: {:?}", profile.team_identifier);
                println!("ExpirationDate: {}", profile.expiration_date);
                println!("ProvisionedDevices: {}", profile.provisioned_devices.len());
                println!("Entitlements: {} keys", profile.entitlements.len());
            }
            Ok(())
        }
        Some(Command::Inspect { path, max_mb, json }) => {
            let cap = max_mb.saturating_mul(1024 * 1024);
            let limits = ZipLimits {
                max_total_uncompressed_bytes: cap,
                max_entry_uncompressed_bytes: cap,
                ..ZipLimits::default()
            };
            let report = inspect_archive_file(&path, limits).map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                match report {
                    MobileArchiveReport::Ipa(ipa) => {
                        println!("Archive: iOS IPA ({})", ipa.app_bundle_name);
                        println!("Info.plist Format: {:?}", ipa.info_plist_format);
                        println!(
                            "Bundle ID: {}",
                            ipa.bundle_identifier.as_deref().unwrap_or("<unknown>")
                        );
                        println!(
                            "Version: {} ({})",
                            ipa.short_version.as_deref().unwrap_or("?"),
                            ipa.build_version.as_deref().unwrap_or("?")
                        );
                        println!(
                            "Mach-O: {} {:?}",
                            ipa.macho_kind.as_deref().unwrap_or("none"),
                            ipa.architectures
                        );
                        if let Some(ref prof) = ipa.provisioning_profile {
                            println!(
                                "Provisioning Profile: {} ({:?}, team={:?}, expires={})",
                                prof.name,
                                prof.profile_type,
                                prof.team_identifier,
                                prof.expiration_date
                            );
                        }
                        println!("SHA-256: {}", ipa.sha256);
                    }
                    MobileArchiveReport::Android(and) => {
                        println!(
                            "Archive: Android {:?} (manifest={:?})",
                            and.kind, and.manifest_format
                        );
                        println!(
                            "Package: {}",
                            and.package_name.as_deref().unwrap_or("<unknown>")
                        );
                        println!(
                            "Version: {} ({})",
                            and.version_name.as_deref().unwrap_or("?"),
                            and.version_code
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "?".to_string())
                        );
                        println!(
                            "SDK: min={:?}, target={:?}",
                            and.min_sdk_version, and.target_sdk_version
                        );
                        println!(
                            "Signed: {} (files={:?}, v2_sig_block={})",
                            and.signing.is_signed,
                            and.signing.signature_files,
                            and.signing.has_apk_sig_block_v2
                        );
                        println!("ABIs: {:?}", and.native_abis);
                        println!("SHA-256: {}", and.sha256);
                    }
                }
            }
            Ok(())
        }
        Some(Command::ValidateMetadata {
            platform,
            path,
            json,
        }) => {
            let report = match platform.as_str() {
                "ios" => {
                    let dir = path.unwrap_or_else(|| PathBuf::from("fastlane/metadata"));
                    let meta = load_ios_metadata(&dir).map_err(|e| e.to_string())?;
                    validate_ios_metadata(&meta)
                }
                "android" => {
                    let dir = path.unwrap_or_else(|| PathBuf::from("fastlane/metadata/android"));
                    let meta = load_android_metadata(&dir).map_err(|e| e.to_string())?;
                    validate_android_metadata(&meta)
                }
                other => {
                    return Err(format!(
                        "unsupported platform '{other}'; expected 'ios' or 'android'"
                    ));
                }
            };
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "Metadata validation ({}): {} ({} locales, {} errors, {} warnings)",
                    report.platform,
                    if report.valid { "VALID" } else { "INVALID" },
                    report.locale_count,
                    report.errors.len(),
                    report.warnings.len()
                );
                for err in &report.errors {
                    println!("  ERROR: {}", err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN:  {}", warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "metadata validation failed with {} errors",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::ParseLog {
            tool,
            input,
            junit,
            json,
        }) => {
            let build_tool = match tool.as_str() {
                "xcodebuild" | "xcode" | "ios" => BuildTool::Xcodebuild,
                "gradle" | "android" => BuildTool::Gradle,
                other => {
                    return Err(format!(
                        "unsupported tool '{other}'; expected 'xcodebuild' or 'gradle'"
                    ));
                }
            };
            let content = fs::read_to_string(&input)
                .map_err(|e| format!("failed reading {}: {e}", input.display()))?;
            let report = parse_build_log(build_tool, &content);
            if let Some(junit_path) = junit {
                fs::write(&junit_path, report.to_junit_xml())
                    .map_err(|e| format!("failed writing {}: {e}", junit_path.display()))?;
            }
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!("{}", report.format_pretty());
            }
            Ok(())
        }
        Some(Command::SignJwt {
            provider,
            key_file,
            key_id,
            issuer_id,
            ttl,
        }) => {
            let key_content = fs::read_to_string(&key_file)
                .map_err(|e| format!("failed reading {}: {e}", key_file.display()))?;
            let now = now_unix_secs();
            match provider.as_str() {
                "asc" => {
                    let kid = key_id
                        .ok_or_else(|| "--key-id is required for provider 'asc'".to_string())?;
                    let iss = issuer_id
                        .ok_or_else(|| "--issuer-id is required for provider 'asc'".to_string())?;
                    let cfg = AppStoreConnectJwtConfig {
                        key_id: kid,
                        issuer_id: iss,
                        issued_at: now,
                        ttl_seconds: ttl.unwrap_or(600),
                        scope: Vec::new(),
                    };
                    let jwt = cfg
                        .sign_es256_pem(&key_content)
                        .map_err(|e| e.to_string())?;
                    println!("{jwt}");
                }
                "gplay" => {
                    let sa = GoogleServiceAccountJson::from_json_str(&key_content)
                        .map_err(|e| e.to_string())?;
                    let jwt = sa
                        .sign_oauth_assertion(now, ttl.unwrap_or(3600))
                        .map_err(|e| e.to_string())?;
                    println!("{jwt}");
                }
                other => {
                    return Err(format!(
                        "unsupported provider '{other}'; expected 'asc' or 'gplay'"
                    ));
                }
            }
            Ok(())
        }
        Some(Command::Pbxproj {
            path,
            target,
            configuration,
            version,
            build_number,
            bundle_id,
            code_sign_style,
            team_id,
            profile_name,
            code_sign_identity,
            dry_run,
            json,
        }) => {
            let pbx_path = if path.is_dir()
                || path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e == "xcodeproj")
            {
                path.join("project.pbxproj")
            } else {
                path
            };
            let mut content = fs::read_to_string(&pbx_path)
                .map_err(|e| format!("failed reading {}: {e}", pbx_path.display()))?;
            let has_mutations = version.is_some()
                || build_number.is_some()
                || bundle_id.is_some()
                || code_sign_style.is_some()
                || team_id.is_some()
                || profile_name.is_some()
                || code_sign_identity.is_some();

            if !has_mutations {
                let summary = inspect_pbxproj(&content).map_err(|e| e.to_string())?;
                if json {
                    let out = serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?;
                    println!("{out}");
                } else {
                    println!(
                        "Xcode project: {} ({} targets, objectVersion={})",
                        pbx_path.display(),
                        summary.targets.len(),
                        summary.object_version.as_deref().unwrap_or("?")
                    );
                    for t in &summary.targets {
                        println!("  Target: {} ({})", t.name, t.uuid);
                        for cfg in &t.configurations {
                            println!(
                                "    [{}] version={} build={} bundle={} sign_style={} team={}",
                                cfg.name,
                                cfg.marketing_version.as_deref().unwrap_or("-"),
                                cfg.current_project_version.as_deref().unwrap_or("-"),
                                cfg.product_bundle_identifier.as_deref().unwrap_or("-"),
                                cfg.code_sign_style.as_deref().unwrap_or("-"),
                                cfg.development_team.as_deref().unwrap_or("-"),
                            );
                        }
                    }
                }
                return Ok(());
            }

            let filter = PbxFilter {
                target,
                build_configuration: configuration,
                include_project_level: false,
            };
            let mut all_changes = Vec::new();
            if let Some(ref ver) = version {
                let res =
                    increment_pbxproj_version_number(&content, parse_version_update(ver), &filter)
                        .map_err(|e| e.to_string())?;
                content = res.content;
                all_changes.extend(res.changes);
            }
            if let Some(ref bn) = build_number {
                let upd = if bn == "increment" {
                    BuildNumberUpdate::Increment
                } else {
                    BuildNumberUpdate::Set(bn.clone())
                };
                let res = increment_pbxproj_build_number(&content, upd, &filter)
                    .map_err(|e| e.to_string())?;
                content = res.content;
                all_changes.extend(res.changes);
            }
            if let Some(ref bid) = bundle_id {
                let res = update_pbxproj_app_identifier(&content, bid, &filter)
                    .map_err(|e| e.to_string())?;
                content = res.content;
                all_changes.extend(res.changes);
            }
            if code_sign_style.is_some()
                || team_id.is_some()
                || profile_name.is_some()
                || code_sign_identity.is_some()
            {
                let upd = CodeSigningUpdate {
                    code_sign_style,
                    team_id,
                    profile_name,
                    code_sign_identity,
                    bundle_identifier: None,
                };
                let res = update_pbxproj_code_signing(&content, &upd, &filter)
                    .map_err(|e| e.to_string())?;
                content = res.content;
                all_changes.extend(res.changes);
            }
            if !dry_run {
                fs::write(&pbx_path, &content)
                    .map_err(|e| format!("failed writing {}: {e}", pbx_path.display()))?;
            }
            if json {
                let out = serde_json::to_string_pretty(&all_changes).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                let mode = if dry_run { " [dry-run]" } else { "" };
                println!(
                    "Updated {} ({} change(s)){mode}",
                    pbx_path.display(),
                    all_changes.len()
                );
                for ch in &all_changes {
                    println!(
                        "  [{} / {}] {}: {:?} -> {}",
                        ch.target_name.as_deref().unwrap_or("Project"),
                        ch.config_name,
                        ch.key,
                        ch.old_value,
                        ch.new_value
                    );
                }
            }
            Ok(())
        }
        Some(Command::VerifySigning {
            cert,
            profile,
            bundle_id,
            team_id,
            aps_env,
            profile_type,
            json,
        }) => {
            let cert_bytes =
                fs::read(&cert).map_err(|e| format!("failed reading {}: {e}", cert.display()))?;
            let parsed_cert = parse_x509_auto(&cert_bytes).map_err(|e| e.to_string())?;
            let prof_bytes = fs::read(&profile)
                .map_err(|e| format!("failed reading {}: {e}", profile.display()))?;
            let parsed_prof = parse_mobileprovision(&prof_bytes).map_err(|e| e.to_string())?;
            let exp_type = match profile_type.as_deref() {
                None => None,
                Some("development") => Some(ProvisioningProfileType::Development),
                Some("ad_hoc" | "adhoc") => Some(ProvisioningProfileType::AdHoc),
                Some("app_store" | "appstore") => Some(ProvisioningProfileType::AppStore),
                Some("enterprise") => Some(ProvisioningProfileType::Enterprise),
                Some(other) => {
                    return Err(format!(
                        "unsupported --profile-type '{other}'; expected development|ad_hoc|app_store|enterprise"
                    ));
                }
            };
            let opts = SigningVerifyOptions {
                expected_bundle_id: bundle_id,
                expected_team_id: team_id,
                expected_aps_environment: aps_env,
                expected_profile_type: exp_type,
                now_unix: now_unix_secs() as i64,
            };
            let report = verify_signing_identity(&parsed_cert, &parsed_prof, &opts);
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "Signing verification: {} (cert='{}', team={:?}, profile='{}' [{:?}], matched_in_profile={})",
                    if report.valid { "VALID" } else { "INVALID" },
                    report.certificate.subject_cn.as_deref().unwrap_or("<unknown>"),
                    report.team_id,
                    report.profile_name,
                    report.profile_type,
                    report.matched_cert_in_profile
                );
                for err in &report.errors {
                    println!("  ERROR [{}]: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "signing verification failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::Preflight {
            platform,
            metadata,
            screenshots,
            html_out,
            json,
        }) => {
            let (report, html) = match platform.as_str() {
                "ios" => {
                    let meta_dir = metadata.unwrap_or_else(|| PathBuf::from("fastlane/metadata"));
                    let shot_dir =
                        screenshots.or_else(|| Some(PathBuf::from("fastlane/screenshots")));
                    let (meta, rep) = preflight_ios_dir(&meta_dir, shot_dir.as_deref())
                        .map_err(|e| e.to_string())?;
                    let preview = render_deliver_html_preview(&rep, Some(&meta), None);
                    (rep, preview)
                }
                "android" => {
                    let meta_dir =
                        metadata.unwrap_or_else(|| PathBuf::from("fastlane/metadata/android"));
                    let (meta, rep) = preflight_android_dir(&meta_dir, screenshots.as_deref())
                        .map_err(|e| e.to_string())?;
                    let preview = render_deliver_html_preview(&rep, None, Some(&meta));
                    (rep, preview)
                }
                other => {
                    return Err(format!(
                        "unsupported platform '{other}'; expected 'ios' or 'android'"
                    ));
                }
            };
            if let Some(ref out_path) = html_out {
                fs::write(out_path, &html)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
            }
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "Preflight ({}): {} ({} locales, {} screenshots, {} metadata errors, {} screenshot errors)",
                    report.platform,
                    if report.valid { "VALID" } else { "INVALID" },
                    report.metadata.locale_count,
                    report.screenshots.len(),
                    report.metadata.errors.len(),
                    report.screenshot_errors.len()
                );
                for err in report
                    .metadata
                    .errors
                    .iter()
                    .chain(report.screenshot_errors.iter())
                {
                    println!("  ERROR: {}", err.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "preflight failed with {} error(s)",
                    report.metadata.errors.len() + report.screenshot_errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::PrivacyManifest {
            path,
            require_app_manifest,
            json,
        }) => {
            let lower = path.to_string_lossy().to_ascii_lowercase();
            if path.is_dir() || lower.ends_with(".xcframework") {
                let report =
                    inspect_xcframework_dir_privacy_manifests(&path).map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "XCFramework Privacy Manifests: {} ({} manifest(s), {} issue(s))",
                        if report.valid { "VALID" } else { "INVALID" },
                        report.manifests.len(),
                        report.issues.len()
                    );
                    for iss in &report.issues {
                        println!("  [{:?}] {}: {}", iss.severity, iss.code, iss.message);
                    }
                }
                if !report.valid {
                    return Err("privacy manifest validation failed".to_string());
                }
            } else if lower.ends_with(".ipa") || lower.ends_with(".zip") {
                let bytes = fs::read(&path)
                    .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
                let report = inspect_archive_privacy_manifests(
                    &bytes,
                    ZipLimits::default(),
                    require_app_manifest,
                )
                .map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "IPA Privacy Manifests: {} ({} manifest(s), app_manifest={}, {} issue(s))",
                        if report.valid { "VALID" } else { "INVALID" },
                        report.manifests.len(),
                        report.app_manifest_present,
                        report.issues.len()
                    );
                    for iss in &report.issues {
                        println!("  [{:?}] {}: {}", iss.severity, iss.code, iss.message);
                    }
                }
                if !report.valid {
                    return Err("IPA privacy manifest validation failed".to_string());
                }
            } else {
                let report = validate_privacy_manifest_file(&path).map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "PrivacyInfo.xcprivacy ({:?}): {} ({} API categories, {} issues)",
                        report.manifest.format,
                        if report.valid { "VALID" } else { "INVALID" },
                        report.manifest.accessed_api_types.len(),
                        report.issues.len()
                    );
                    for iss in &report.issues {
                        println!("  [{:?}] {}: {}", iss.severity, iss.code, iss.message);
                    }
                }
                if !report.valid {
                    return Err("PrivacyInfo.xcprivacy validation failed".to_string());
                }
            }
            Ok(())
        }
        Some(Command::ExportOptions { path, json }) => {
            let report = parse_export_options_plist_file(&path).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "ExportOptions.plist ({:?}): {} (method={:?}, signingStyle={:?}, teamID={:?})",
                    report.format,
                    if report.valid { "VALID" } else { "INVALID" },
                    report.options.method,
                    report.options.signing_style,
                    report.options.team_id
                );
                for iss in &report.issues {
                    println!("  [{:?}] {}: {}", iss.severity, iss.code, iss.message);
                }
            }
            if !report.valid {
                return Err("ExportOptions.plist validation failed".to_string());
            }
            Ok(())
        }
        Some(Command::VerifyApk { path, max_mb, json }) => {
            let limits = ZipLimits {
                max_total_uncompressed_bytes: max_mb.saturating_mul(1024 * 1024),
                ..ZipLimits::default()
            };
            let report = verify_apk_manifest_file(&path, limits).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "APK/AAB MANIFEST.MF Integrity: {} (verified={}, tampered={}, unsigned={}, missing={}, v2_sig_block={})",
                    if report.valid { "VALID" } else { "INVALID" },
                    report.verified_entries,
                    report.tampered_entries.len(),
                    report.unsigned_entries.len(),
                    report.missing_entries.len(),
                    report.has_apk_sig_block_v2
                );
                for iss in &report.issues {
                    println!("  [{:?}] {}: {}", iss.severity, iss.code, iss.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "APK/AAB integrity verification failed ({} issue(s))",
                    report.issues.len()
                ));
            }
            Ok(())
        }
        Some(Command::Doctor(args)) => {
            let DoctorCmdArgs {
                path,
                fastfile,
                pbxproj,
                info_plist,
                privacy_manifest,
                export_options,
                gradle,
                cert,
                profile,
                entitlements,
                app_icon,
                archive,
                ipa,
                dsym,
                bundle_id,
                team_id,
                min_target_sdk,
                annotations,
                json,
            } = *args;
            let redactor = SecretRedactor::from_process_env();
            let opts = DoctorOptions {
                project_dir: path,
                now_unix: now_unix_secs() as i64,
                fastfile,
                pbxproj,
                info_plist,
                privacy_manifest,
                export_options,
                gradle,
                cert,
                profile,
                entitlements,
                app_icon,
                apk_or_aab: archive,
                ipa,
                dsym_zip: dsym,
                bundle_id,
                team_id,
                min_target_sdk,
                ..DoctorOptions::default()
            };
            let report = run_doctor(&opts, Some(&redactor));

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else if annotations == "gitlab-json" {
                let gl = format_doctor_gitlab_code_quality(&report, Some(&redactor));
                println!(
                    "{}",
                    serde_json::to_string_pretty(&gl).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "fastlane-rs doctor: {} ({} run, {} passed, {} warned, {} failed, {} skipped)",
                    if report.ok { "HEALTHY" } else { "UNHEALTHY" },
                    report.summary.checks_run,
                    report.summary.checks_passed,
                    report.summary.checks_warned,
                    report.summary.checks_failed,
                    report.summary.checks_skipped
                );
                for chk in &report.checks {
                    println!("  [{:?}] {}: {}", chk.status, chk.name, chk.summary);
                }
                if annotations != "none" {
                    let provider = if annotations == "auto" {
                        let env_map: BTreeMap<String, String> = std::env::vars().collect();
                        detect_ci_provider(&env_map)
                    } else {
                        CiProvider::parse_name(&annotations).unwrap_or(CiProvider::Generic)
                    };
                    let rendered = format_doctor_annotations(&report, provider, Some(&redactor));
                    if !rendered.is_empty() {
                        println!("{rendered}");
                    }
                } else {
                    for d in &report.diagnostics {
                        println!(
                            "  [{:?}] [{}] {}: {}",
                            d.severity,
                            d.code,
                            d.file.as_deref().unwrap_or("-"),
                            d.message
                        );
                    }
                }
            }

            if !report.ok {
                return Err(format!(
                    "doctor preflight failed with {} error(s) and {} warning(s)",
                    report.summary.error_count, report.summary.warning_count
                ));
            }
            Ok(())
        }
        Some(Command::Coverage(args)) => {
            let CoverageCmdArgs {
                files,
                format,
                min_coverage,
                min_branch_coverage,
                min_function_coverage,
                min_file_coverage,
                file_thresholds,
                ignore,
                markdown,
                markdown_out,
                annotations,
                json,
            } = *args;
            let redactor = SecretRedactor::from_process_env();
            let explicit_fmt = match format.to_ascii_lowercase().as_str() {
                "auto" => None,
                "lcov" => Some(CoverageFormat::Lcov),
                "cobertura" => Some(CoverageFormat::Cobertura),
                "jacoco" => Some(CoverageFormat::Jacoco),
                other => {
                    return Err(format!(
                        "unsupported coverage format '{other}'; expected auto|lcov|cobertura|jacoco"
                    ));
                }
            };

            let mut parsed_reports = Vec::new();
            for path in &files {
                let raw = fs::read_to_string(path)
                    .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
                let rep = match explicit_fmt {
                    Some(fmt) => parse_coverage_with_format(fmt, &raw),
                    None => parse_coverage_auto(&raw),
                }
                .map_err(|e| format!("{}: {e}", path.display()))?;
                parsed_reports.push(rep);
            }
            let merged = merge_coverage_reports(&parsed_reports);

            let mut per_file = BTreeMap::new();
            for rule in &file_thresholds {
                let (glob, pct_str) = rule
                    .split_once('=')
                    .ok_or_else(|| format!("expected --file-threshold GLOB=PCT, got '{rule}'"))?;
                let pct = parse_coverage_pct_x100(pct_str).map_err(|e| e.to_string())?;
                per_file.insert(glob.trim().to_string(), pct);
            }

            let opts = CoverageGateOptions {
                min_line_coverage_pct_x100: min_coverage
                    .as_deref()
                    .map(parse_coverage_pct_x100)
                    .transpose()
                    .map_err(|e| e.to_string())?,
                min_branch_coverage_pct_x100: min_branch_coverage
                    .as_deref()
                    .map(parse_coverage_pct_x100)
                    .transpose()
                    .map_err(|e| e.to_string())?,
                min_function_coverage_pct_x100: min_function_coverage
                    .as_deref()
                    .map(parse_coverage_pct_x100)
                    .transpose()
                    .map_err(|e| e.to_string())?,
                min_file_coverage_pct_x100: min_file_coverage
                    .as_deref()
                    .map(parse_coverage_pct_x100)
                    .transpose()
                    .map_err(|e| e.to_string())?,
                per_file_thresholds: per_file,
                ignore_globs: ignore,
            };

            let gate = evaluate_coverage_gate(&merged, &opts);
            let md = format_coverage_markdown(&gate);

            if let Some(ref md_path) = markdown_out {
                fs::write(md_path, &md)
                    .map_err(|e| format!("failed writing {}: {e}", md_path.display()))?;
            }

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&gate).map_err(|e| e.to_string())?
                );
            } else if annotations == "gitlab-json" {
                let gl = format_coverage_gitlab_code_quality(&gate, Some(&redactor));
                println!(
                    "{}",
                    serde_json::to_string_pretty(&gl).map_err(|e| e.to_string())?
                );
            } else if markdown {
                print!("{md}");
            } else {
                println!(
                    "Coverage Gate: {} | Lines: {} ({}/{}) | Branches: {} ({}/{}) | Functions: {} ({}/{})",
                    if gate.passed { "PASSED" } else { "FAILED" },
                    format_pct_x100(gate.report.line_rate_pct_x100),
                    gate.report.lines_covered,
                    gate.report.lines_valid,
                    format_pct_x100(gate.report.branch_rate_pct_x100),
                    gate.report.branches_covered,
                    gate.report.branches_valid,
                    format_pct_x100(gate.report.function_rate_pct_x100),
                    gate.report.functions_covered,
                    gate.report.functions_valid,
                );
                if annotations != "none" {
                    let provider = if annotations == "auto" {
                        let env_map: BTreeMap<String, String> = std::env::vars().collect();
                        detect_ci_provider(&env_map)
                    } else {
                        CiProvider::parse_name(&annotations).unwrap_or(CiProvider::Generic)
                    };
                    let rendered = format_coverage_annotations(&gate, provider, Some(&redactor));
                    if !rendered.is_empty() {
                        println!("{rendered}");
                    }
                } else {
                    for v in &gate.violations {
                        println!("  FAIL [{}]: {}", v.code, v.message);
                    }
                }
            }

            if !gate.passed {
                return Err(format!(
                    "coverage gate failed with {} violation(s)",
                    gate.violations.len()
                ));
            }
            Ok(())
        }
        Some(Command::ValidateAppicon { path, json }) => {
            let report = validate_appiconset_dir(&path).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "AppIcon validation ({}): {} ({} slot(s), 1024x1024 marketing={}, {} error(s), {} warning(s))",
                    path.display(),
                    if report.valid { "VALID" } else { "INVALID" },
                    report.slots_checked,
                    report.has_marketing_1024,
                    report.errors.len(),
                    report.warnings.len()
                );
                for err in &report.errors {
                    println!("  ERROR [{}]: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "AppIcon validation failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::ValidateEntitlements {
            entitlements,
            profile,
            bundle_id,
            json,
        }) => {
            let ent_bytes = fs::read(&entitlements)
                .map_err(|e| format!("failed reading {}: {e}", entitlements.display()))?;
            let prof_bytes = fs::read(&profile)
                .map_err(|e| format!("failed reading {}: {e}", profile.display()))?;
            let parsed_profile = parse_mobileprovision(&prof_bytes).map_err(|e| e.to_string())?;
            let opts = EntitlementsVerifyOptions {
                expected_bundle_id: bundle_id,
            };
            let report = validate_entitlements_against_profile(&ent_bytes, &parsed_profile, &opts)
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Entitlements validation vs '{}' ({:?}): {} ({} key(s), {} error(s), {} warning(s))",
                    report.profile_name,
                    report.profile_type,
                    if report.valid { "VALID" } else { "INVALID" },
                    report.checked_keys.len(),
                    report.errors.len(),
                    report.warnings.len()
                );
                for err in &report.errors {
                    println!("  ERROR [{}]: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "entitlements validation failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::Migrate { fastfile, json }) => {
            let src = fs::read_to_string(&fastfile)
                .map_err(|e| format!("failed reading {}: {e}", fastfile.display()))?;
            let report = analyze_fastfile_migration(&src).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", format_migration_report(&report));
            }
            Ok(())
        }
        Some(Command::Init {
            platform,
            dir,
            app_id,
            team_id,
            force,
            dry_run,
            json,
        }) => {
            let init_plat = InitPlatform::parse(&platform).map_err(|e| e.to_string())?;
            let plan = scaffold_fastlane_project(init_plat, app_id.as_deref(), team_id.as_deref());
            if !dry_run {
                write_scaffold_to_dir(&dir, &plan, force).map_err(|e| e.to_string())?;
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?
                );
            } else {
                let verb = if dry_run { "Would create" } else { "Created" };
                println!(
                    "{verb} {} fastlane-rs file(s) for {:?} ({}):",
                    plan.files.len(),
                    plan.platform,
                    plan.app_id
                );
                for path in plan.files.keys() {
                    println!("  - {path}");
                }
            }
            Ok(())
        }
        Some(Command::ValidateIpa {
            path,
            require_export_compliance,
            max_mb,
            json,
        }) => {
            let limits = ZipLimits {
                max_total_uncompressed_bytes: max_mb.saturating_mul(1024 * 1024),
                ..ZipLimits::default()
            };
            let opts = IpaPreflightOptions {
                require_export_compliance,
            };
            let report =
                validate_ipa_preflight_file(&path, limits, &opts).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "IPA Preflight ({}): {} — extensions={}, usage_checks={}, export_compliance={:?}, errors={}, warnings={}",
                    report.app_bundle_name,
                    if report.valid { "PASS" } else { "FAIL" },
                    report.app_extensions.len(),
                    report.required_usage_descriptions.len(),
                    report.export_compliance_status,
                    report.errors.len(),
                    report.warnings.len()
                );
                for err in &report.errors {
                    println!(
                        "  ERROR [{}]: {}",
                        err.itms_code.as_deref().unwrap_or(&err.code),
                        err.message
                    );
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "IPA ITMS preflight failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::InspectAxml {
            path,
            min_target_sdk,
            max_mb,
            json,
        }) => {
            let bytes =
                fs::read(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            let is_apk = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
                || bytes.starts_with(b"PK\x03\x04");
            let report = if is_apk {
                let limits = ZipLimits {
                    max_total_uncompressed_bytes: max_mb.saturating_mul(1024 * 1024),
                    ..ZipLimits::default()
                };
                inspect_apk_axml_bytes(&bytes, limits, min_target_sdk as i64)
                    .map_err(|e| e.to_string())?
            } else {
                let info = parse_axml_manifest(&bytes).map_err(|e| e.to_string())?;
                validate_axml_manifest_release(&info, min_target_sdk as i64)
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Android AXML ({:?}): {} — package={:?} versionCode={:?} versionName={:?} minSdk={:?} targetSdk={:?} debuggable={:?} permissions={}",
                    report.manifest.string_pool_encoding,
                    if report.release_ready { "RELEASE_READY" } else { "BLOCKED" },
                    report.manifest.package_name,
                    report.manifest.version_code,
                    report.manifest.version_name,
                    report.manifest.min_sdk_version,
                    report.manifest.target_sdk_version,
                    report.manifest.debuggable,
                    report.manifest.permissions.len()
                );
                for err in &report.errors {
                    println!("  ERROR [{}]: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.release_ready {
                return Err(format!(
                    "Android AXML release preflight blocked with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::ImportTesters {
            csv,
            groups,
            bundle_id,
            api_base_url,
            key_file,
            key_id,
            issuer_id,
            fail_on_invalid,
            dry_run,
            json,
        }) => {
            let csv_src = fs::read_to_string(&csv)
                .map_err(|e| format!("failed reading {}: {e}", csv.display()))?;
            let is_live = !dry_run
                && bundle_id.is_some()
                && key_file.is_some()
                && key_id.is_some()
                && issuer_id.is_some();

            if !is_live {
                let report = parse_testers_csv(&csv_src, &groups).map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "TestFlight CSV Plan: total_rows={} valid={} duplicates_merged={} invalid={}",
                        report.total_rows,
                        report.valid_count,
                        report.duplicates_merged,
                        report.invalid_count
                    );
                    for err in &report.row_errors {
                        println!("  INVALID row {}: {}", err.row, err.reason);
                    }
                }
                if fail_on_invalid && report.invalid_count > 0 {
                    return Err(format!(
                        "TestFlight CSV validation failed with {} invalid row(s)",
                        report.invalid_count
                    ));
                }
                return Ok(());
            }

            let bundle = bundle_id.ok_or_else(|| "missing --bundle-id".to_string())?;
            let kf = key_file.ok_or_else(|| "missing --key-file".to_string())?;
            let kid = key_id.ok_or_else(|| "missing --key-id".to_string())?;
            let iss = issuer_id.ok_or_else(|| "missing --issuer-id".to_string())?;
            let pem = fs::read_to_string(&kf)
                .map_err(|e| format!("failed reading {}: {e}", kf.display()))?;
            let jwt_cfg = AppStoreConnectJwtConfig {
                key_id: kid,
                issuer_id: iss,
                issued_at: now_unix_secs(),
                ttl_seconds: 600,
                scope: Vec::new(),
            };
            let token = jwt_cfg.sign_es256_pem(&pem).map_err(|e| e.to_string())?;
            let base =
                api_base_url.unwrap_or_else(|| "https://api.appstoreconnect.apple.com".to_string());
            let client = AppStoreConnectClient::new(base, token);
            let params = TestFlightBulkSyncParams {
                bundle_id: bundle,
                csv_source: csv_src,
                default_groups: groups,
                fail_on_invalid_rows: fail_on_invalid,
            };
            let res = sync_testflight_testers_csv(&client, &params).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "TestFlight Sync ({}): created={} already_exists={} groups_updated={} failed={} retries={}",
                    res.app_id,
                    res.created_count,
                    res.already_exists_count,
                    res.groups_updated_count,
                    res.failed_count,
                    res.total_retries
                );
            }
            if res.failed_count > 0 {
                return Err(format!(
                    "TestFlight bulk tester sync had {} failure(s)",
                    res.failed_count
                ));
            }
            Ok(())
        }
        Some(Command::InspectAab {
            path,
            min_target_sdk,
            max_mb,
            json,
        }) => {
            let limits = ZipLimits {
                max_total_uncompressed_bytes: max_mb.saturating_mul(1024 * 1024),
                ..ZipLimits::default()
            };
            let report = inspect_aab_protobuf_file(&path, limits).map_err(|e| e.to_string())?;
            let preflight = validate_aab_release(&report, i64::from(min_target_sdk));
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&preflight).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "AAB Protobuf Preflight ({}): {} (pkg={} vc={} vn={} targetSdk={:?} debuggable={:?} splits_abi={:?})",
                    path.display(),
                    if preflight.valid { "VALID" } else { "FAILED" },
                    preflight.report.manifest.package_name.as_deref().unwrap_or("<none>"),
                    preflight.report.manifest.version_code.map(|v| v.to_string()).unwrap_or_else(|| "<none>".to_string()),
                    preflight.report.manifest.version_name.as_deref().unwrap_or("<none>"),
                    preflight.report.manifest.target_sdk_version,
                    preflight.report.manifest.debuggable,
                    preflight.report.bundle_config.as_ref().map(|c| c.split_abi_enabled)
                );
                for iss in preflight.errors.iter().chain(&preflight.warnings) {
                    println!("  [{:?}] {}: {}", iss.severity, iss.code, iss.message);
                }
            }
            if !preflight.valid {
                return Err(format!(
                    "AAB protobuf release preflight failed with {} error(s)",
                    preflight.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::VerifyDsym {
            ipa,
            dsym,
            max_mb,
            json,
        }) => {
            let limits = ZipLimits {
                max_total_uncompressed_bytes: max_mb.saturating_mul(1024 * 1024),
                ..ZipLimits::default()
            };
            let report =
                verify_ipa_dsym_match_files(&ipa, &dsym, limits).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "dSYM UUID Verification: {} ({}/{} slices matched across {} binaries)",
                    if report.ready_for_symbol_upload {
                        "READY"
                    } else {
                        "MISMATCH"
                    },
                    report.matched_slices,
                    report.total_slices_checked,
                    report.total_binaries_checked
                );
                for iss in report.errors.iter().chain(&report.warnings) {
                    println!(
                        "  [{:?}] {} ({}): {}",
                        iss.severity, iss.code, iss.binary, iss.message
                    );
                }
            }
            if !report.valid {
                return Err(format!(
                    "dSYM UUID verification failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::DiffMetadata {
            platform,
            metadata,
            remote_json,
            delete_stale,
            json,
        }) => {
            let raw = fs::read_to_string(&remote_json)
                .map_err(|e| format!("failed reading {}: {e}", remote_json.display()))?;
            let remote_val: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let remote_locales: Vec<RemoteLocaleState> = remote_val
                .get("locales")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let remote_screenshots: Vec<RemoteScreenshotAsset> = remote_val
                .get("screenshots")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let opts = StoreDiffOptions {
                delete_stale_screenshots: delete_stale,
                only_locales: Vec::new(),
            };
            let plan = if platform.eq_ignore_ascii_case("android") {
                let meta = load_android_metadata(&metadata).map_err(|e| e.to_string())?;
                plan_supply_diff(&meta, &[], &remote_locales, &remote_screenshots, &opts)
            } else {
                let meta = load_ios_metadata(&metadata).map_err(|e| e.to_string())?;
                plan_deliver_diff(&meta, &[], &remote_locales, &remote_screenshots, &opts)
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Store Diff ({}): locales create={} update={} unchanged={} | screenshots upload={} skip={} delete={} | bytes_saved={}",
                    plan.platform,
                    plan.locales_created,
                    plan.locales_updated,
                    plan.locales_unchanged,
                    plan.screenshots_uploaded,
                    plan.screenshots_skipped,
                    plan.screenshots_deleted,
                    plan.bytes_saved_by_diff
                );
            }
            Ok(())
        }
        Some(Command::ReleaseNotes {
            current_version,
            repo,
            from,
            to,
            prerelease,
            provider,
            owner_repo,
            json,
        }) => {
            let mut cmd = std::process::Command::new("git");
            cmd.current_dir(&repo)
                .arg("log")
                .arg("--date=short")
                .arg("--pretty=format:%H%x1f%h%x1f%an%x1f%ad%x1f%P%x1f%s%x1f%b%x1e");
            if let Some(ref f) = from {
                cmd.arg(format!("{f}..{to}"));
            } else {
                cmd.arg(&to);
            }
            let out = cmd
                .output()
                .map_err(|e| format!("failed running git log: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "git log failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let commits = parse_git_log_records(&String::from_utf8_lossy(&out.stdout));
            let calc = calculate_next_semver(
                &current_version,
                &commits,
                &SemVerCalculationOptions {
                    prerelease_tag: prerelease,
                    ..SemVerCalculationOptions::default()
                },
            )
            .map_err(|e| e.to_string())?;
            let tag = format!("v{}", calc.next_version);
            let changelog = generate_grouped_changelog(
                &calc.parsed_commits,
                &GroupedChangelogOptions {
                    version_tag: tag.clone(),
                    previous_tag: from,
                    ..GroupedChangelogOptions::default()
                },
            );
            let payload = match provider.as_deref() {
                Some("github") => {
                    let slug = owner_repo.as_deref().unwrap_or("owner/repo");
                    let (owner, repo_name) = slug.split_once('/').unwrap_or((slug, "repo"));
                    Some(build_github_release_payload(
                        &GitHubReleaseParams {
                            owner: owner.to_string(),
                            repo: repo_name.to_string(),
                            tag_name: tag.clone(),
                            target_commitish: None,
                            name: tag.clone(),
                            body: changelog.clone(),
                            draft: false,
                            prerelease: calc.next_version.contains('-'),
                            generate_release_notes: false,
                            upsert: true,
                        },
                        None,
                    ))
                }
                Some("gitlab") => Some(build_gitlab_release_payload(
                    &GitLabReleaseParams {
                        project: owner_repo.unwrap_or_else(|| "group/project".to_string()),
                        name: tag.clone(),
                        tag_name: tag.clone(),
                        ref_name: None,
                        description: changelog.clone(),
                        milestones: Vec::new(),
                        asset_links: Vec::new(),
                    },
                    None,
                )),
                _ => None,
            };

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "semver": calc,
                        "tag": tag,
                        "changelog": changelog,
                        "provider_payload": payload,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Next version: {} ({:?})\n",
                    calc.next_version, calc.bump_level
                );
                println!("{changelog}");
            }
            Ok(())
        }
        Some(Command::ReleaseIos(args)) => {
            let ReleaseIosCmdArgs {
                api_base_url,
                token,
                key_file,
                key_id,
                issuer_id,
                app_id,
                version_id,
                build_id,
                phased_release,
                phased_release_id,
                age_rating_json,
                age_rating_id,
                encryption_json,
                submit_review,
                cancel_submission,
                max_polls,
                gate_json,
                dry_run,
                json,
            } = *args;
            let age_rating: Option<AgeRatingDeclarationSpec> = if let Some(ref p) = age_rating_json
            {
                let raw = fs::read_to_string(p)
                    .map_err(|e| format!("failed reading {}: {e}", p.display()))?;
                Some(
                    serde_json::from_str(&raw)
                        .map_err(|e| format!("invalid age rating JSON: {e}"))?,
                )
            } else {
                None
            };
            let encryption: Option<AppEncryptionDeclarationSpec> =
                if let Some(ref p) = encryption_json {
                    let raw = fs::read_to_string(p)
                        .map_err(|e| format!("failed reading {}: {e}", p.display()))?;
                    Some(
                        serde_json::from_str(&raw)
                            .map_err(|e| format!("invalid encryption JSON: {e}"))?,
                    )
                } else {
                    None
                };
            let (gate_policy, gate_metrics): (
                Option<ReleaseGatePolicy>,
                Option<ReleaseGateMetrics>,
            ) = if let Some(ref p) = gate_json {
                let raw = fs::read_to_string(p)
                    .map_err(|e| format!("failed reading {}: {e}", p.display()))?;
                let v: serde_json::Value =
                    serde_json::from_str(&raw).map_err(|e| format!("invalid gate JSON: {e}"))?;
                let pol: ReleaseGatePolicy = v
                    .get("policy")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid gate policy: {e}"))?
                    .unwrap_or_default();
                let met: ReleaseGateMetrics = v
                    .get("metrics")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid gate metrics: {e}"))?
                    .unwrap_or_default();
                (Some(pol), Some(met))
            } else {
                (None, None)
            };

            if dry_run {
                let gate_report = gate_policy
                    .as_ref()
                    .map(|p| evaluate_release_gate(p, &gate_metrics.clone().unwrap_or_default()));
                let age_report = age_rating.as_ref().map(validate_age_rating_declaration);
                let ok = gate_report.as_ref().map(|g| g.passed).unwrap_or(true)
                    && age_report.as_ref().map(|a| a.valid).unwrap_or(true);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "dry_run": true,
                            "passed": ok,
                            "gate_report": gate_report,
                            "age_rating_validation": age_report,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "release-ios dry-run: {}",
                        if ok { "PASS" } else { "BLOCKED" }
                    );
                    if let Some(ref ar) = age_report {
                        println!("  Age rating tier: {}", ar.computed_age_tier);
                    }
                    if let Some(ref gr) = gate_report {
                        for r in &gr.blocking_reasons {
                            println!("  - {r}");
                        }
                    }
                }
                if !ok {
                    return Err("release-ios preflight/gate checks failed".to_string());
                }
                return Ok(());
            }

            let bearer = if let Some(t) = token {
                t
            } else if let (Some(kf), Some(kid), Some(iss)) = (key_file, key_id, issuer_id) {
                let pem = fs::read_to_string(&kf)
                    .map_err(|e| format!("failed reading {}: {e}", kf.display()))?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let cfg = AppStoreConnectJwtConfig {
                    key_id: kid,
                    issuer_id: iss,
                    issued_at: now,
                    ttl_seconds: 600,
                    scope: Vec::new(),
                };
                cfg.sign_es256_pem(&pem).map_err(|e| e.to_string())?
            } else {
                return Err(
                    "release-ios requires --token or (--key-file, --key-id, --issuer-id) unless --dry-run is set"
                        .to_string(),
                );
            };
            let base =
                api_base_url.unwrap_or_else(|| "https://api.appstoreconnect.apple.com".to_string());
            let retry = RetryPolicy::default();

            if let Some(sub_id) = cancel_submission {
                let (st, retries) = asc_cancel_review_submission(&base, &bearer, &sub_id, &retry)
                    .map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "submission_id": sub_id,
                            "state": st,
                            "retries": retries,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!("Canceled review submission {sub_id} -> {}", st.as_asc_str());
                }
                return Ok(());
            }

            if let (Some(ref action), Some(ref pr_id)) = (&phased_release, &phased_release_id) {
                match action.to_ascii_lowercase().as_str() {
                    "delete" => {
                        let retries = asc_delete_phased_release(&base, &bearer, pr_id, &retry)
                            .map_err(|e| e.to_string())?;
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "deleted": true,
                                    "phased_release_id": pr_id,
                                    "retries": retries,
                                }))
                                .map_err(|e| e.to_string())?
                            );
                        } else {
                            println!("Deleted phased release {pr_id}");
                        }
                        return Ok(());
                    }
                    "pause" | "paused" | "resume" | "active" | "complete" => {
                        let target = match action.to_ascii_lowercase().as_str() {
                            "pause" | "paused" => PhasedReleaseState::Paused,
                            "resume" | "active" => PhasedReleaseState::Active,
                            _ => PhasedReleaseState::Complete,
                        };
                        let rec = asc_update_phased_release(&base, &bearer, pr_id, target, &retry)
                            .map_err(|e| e.to_string())?;
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                            );
                        } else {
                            println!(
                                "Phased release {} -> {} (day {})",
                                rec.id,
                                rec.state.as_asc_str(),
                                rec.current_day_number
                            );
                        }
                        return Ok(());
                    }
                    _ => {}
                }
            }

            let pr_initial = match phased_release.as_deref() {
                Some("active") | Some("ACTIVE") => Some(PhasedReleaseState::Active),
                Some("inactive") | Some("INACTIVE") => Some(PhasedReleaseState::Inactive),
                _ => None,
            };
            let res = execute_ios_governed_release(
                &base,
                &bearer,
                &IosGovernedReleaseParams {
                    app_id: app_id.unwrap_or_else(|| "app-default".to_string()),
                    app_store_version_id: version_id.unwrap_or_else(|| "ver-default".to_string()),
                    build_id,
                    platform: "IOS".to_string(),
                    phased_release_initial_state: pr_initial,
                    age_rating_declaration_id: age_rating_id,
                    age_rating,
                    encryption,
                    submit_for_review: submit_review,
                    poll_until_terminal: true,
                    max_polls,
                    release_gate_policy: gate_policy,
                    release_gate_metrics: gate_metrics,
                },
                &retry,
            )
            .map_err(|e| e.to_string())?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else if res.blocked_by_gate {
                println!("release-ios BLOCKED by release gate");
            } else {
                println!("release-ios completed successfully");
            }
            if res.blocked_by_gate {
                return Err("release-ios blocked by release-gate policy".to_string());
            }
            Ok(())
        }
        Some(Command::ReleaseAndroid(args)) => {
            let ReleaseAndroidCmdArgs {
                api_base_url,
                token,
                package_name,
                track,
                internal_sharing_artifact,
                version_code,
                user_fraction,
                countries,
                rest_of_world,
                availability_json,
                gate_json,
                dry_run,
                json,
            } = *args;
            let country_targeting = countries.as_ref().map(|csv| PlayCountryTargetingSpec {
                countries: csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect(),
                include_rest_of_world: rest_of_world,
            });
            let (gate_policy, gate_metrics): (
                Option<ReleaseGatePolicy>,
                Option<ReleaseGateMetrics>,
            ) = if let Some(ref p) = gate_json {
                let raw = fs::read_to_string(p)
                    .map_err(|e| format!("failed reading {}: {e}", p.display()))?;
                let v: serde_json::Value =
                    serde_json::from_str(&raw).map_err(|e| format!("invalid gate JSON: {e}"))?;
                let pol: ReleaseGatePolicy = v
                    .get("policy")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid gate policy: {e}"))?
                    .unwrap_or_default();
                let met: ReleaseGateMetrics = v
                    .get("metrics")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid gate metrics: {e}"))?
                    .unwrap_or_default();
                (Some(pol), Some(met))
            } else {
                (None, None)
            };

            if dry_run {
                let gate_report = gate_policy
                    .as_ref()
                    .map(|p| evaluate_release_gate(p, &gate_metrics.clone().unwrap_or_default()));
                let country_report = match (&availability_json, &country_targeting) {
                    (Some(avail_path), Some(targeting)) => {
                        let raw = fs::read_to_string(avail_path)
                            .map_err(|e| format!("failed reading {}: {e}", avail_path.display()))?;
                        let avail: PlayTrackCountryAvailability = serde_json::from_str(&raw)
                            .map_err(|e| format!("invalid availability JSON: {e}"))?;
                        Some(validate_play_country_matrix(&avail, targeting))
                    }
                    _ => None,
                };
                let ok = gate_report.as_ref().map(|g| g.passed).unwrap_or(true)
                    && country_report.as_ref().map(|c| c.valid).unwrap_or(true);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "dry_run": true,
                            "passed": ok,
                            "gate_report": gate_report,
                            "country_matrix": country_report,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "release-android dry-run: {}",
                        if ok { "PASS" } else { "BLOCKED" }
                    );
                }
                if !ok {
                    return Err("release-android preflight/gate checks failed".to_string());
                }
                return Ok(());
            }

            let bearer = token.ok_or_else(|| {
                "release-android requires --token (or --dry-run for offline validation)".to_string()
            })?;
            let base = api_base_url
                .unwrap_or_else(|| "https://androidpublisher.googleapis.com".to_string());

            let ias_params = if let Some(ref art_path) = internal_sharing_artifact {
                let bytes = fs::read(art_path)
                    .map_err(|e| format!("failed reading {}: {e}", art_path.display()))?;
                let kind = if art_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.eq_ignore_ascii_case("apk"))
                    .unwrap_or(false)
                {
                    PlayArtifactKind::Apk
                } else {
                    PlayArtifactKind::Bundle
                };
                Some(PlayInternalSharingUploadParams {
                    package_name: package_name.clone(),
                    artifact_kind: kind,
                    artifact_bytes: bytes,
                })
            } else {
                None
            };

            let res = execute_android_governed_release(
                &base,
                &bearer,
                &AndroidGovernedReleaseParams {
                    package_name,
                    track,
                    version_code,
                    release_name: None,
                    user_fraction,
                    internal_sharing_artifact: ias_params,
                    country_targeting,
                    release_gate_policy: gate_policy,
                    release_gate_metrics: gate_metrics,
                },
                &RetryPolicy::default(),
            )
            .map_err(|e| e.to_string())?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else if res.blocked_by_gate {
                println!("release-android BLOCKED by release gate");
            } else if let Some(ref cm) = res.country_matrix {
                if !cm.valid {
                    println!(
                        "release-android BLOCKED by countryAvailability ({} issues)",
                        cm.issues.len()
                    );
                } else {
                    println!("release-android committed={}", res.committed);
                }
            } else {
                println!("release-android completed (committed={})", res.committed);
            }
            if res.blocked_by_gate
                || res
                    .country_matrix
                    .as_ref()
                    .map(|c| !c.valid)
                    .unwrap_or(false)
            {
                return Err("release-android blocked by governance check".to_string());
            }
            Ok(())
        }
        Some(Command::AuditDeps {
            path,
            files,
            deny_licenses,
            licenses_json,
            allow_unpinned,
            fail_on_unknown_license,
            annotations,
            json,
        }) => {
            let deps = load_mobile_dependencies(Some(&path), &files).map_err(|e| e.to_string())?;
            let license_overrides: BTreeMap<String, String> = if let Some(ref lp) = licenses_json {
                let raw = fs::read_to_string(lp)
                    .map_err(|e| format!("failed reading {}: {e}", lp.display()))?;
                serde_json::from_str(&raw).map_err(|e| format!("invalid licenses JSON: {e}"))?
            } else {
                BTreeMap::new()
            };
            let deny_list: Vec<String> = deny_licenses
                .as_deref()
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();

            let report = audit_dependencies(
                &deps,
                &DependencyAuditOptions {
                    deny_licenses: deny_list,
                    license_overrides,
                    allow_unpinned,
                    allow_local_paths: false,
                    fail_on_unknown_license,
                    fail_on_warnings: false,
                },
            );

            let redactor = SecretRedactor::from_process_env();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else if annotations != "none" {
                if annotations == "gitlab-json" {
                    let out = format_audit_gitlab_code_quality(&report, &redactor)
                        .map_err(|e| e.to_string())?;
                    println!("{out}");
                } else {
                    let provider = match annotations.as_str() {
                        "github" => CiProvider::GitHubActions,
                        "gitlab" => CiProvider::GitLabCi,
                        "bitrise" => CiProvider::Bitrise,
                        "circleci" => CiProvider::CircleCi,
                        _ => {
                            let env_map: BTreeMap<String, String> = std::env::vars().collect();
                            detect_ci_provider(&env_map)
                        }
                    };
                    println!("{}", format_audit_annotations(&report, provider, &redactor));
                }
            } else {
                println!(
                    "audit-deps: {} dependencies scanned — {} error(s), {} warning(s) [{}]",
                    report.total_dependencies,
                    report.error_count,
                    report.warning_count,
                    if report.passed { "PASS" } else { "FAIL" }
                );
                for f in &report.findings {
                    println!("  [{:?}] {}: {}", f.severity, f.code, f.message);
                }
            }
            if !report.passed {
                return Err(format!(
                    "audit-deps failed with {} error(s)",
                    report.error_count
                ));
            }
            Ok(())
        }
        Some(Command::Sbom {
            path,
            files,
            app_name,
            app_version,
            licenses_json,
            timestamp,
            output,
            validate,
        }) => {
            let deps = load_mobile_dependencies(Some(&path), &files).map_err(|e| e.to_string())?;
            let license_overrides: BTreeMap<String, String> = if let Some(ref lp) = licenses_json {
                let raw = fs::read_to_string(lp)
                    .map_err(|e| format!("failed reading {}: {e}", lp.display()))?;
                serde_json::from_str(&raw).map_err(|e| format!("invalid licenses JSON: {e}"))?
            } else {
                BTreeMap::new()
            };
            let bom = generate_cyclonedx_1_5_sbom(
                &deps,
                &CycloneDxSbomOptions {
                    app_name,
                    app_version,
                    timestamp,
                    serial_number: None,
                    license_overrides,
                },
            );
            let rendered = serde_json::to_string_pretty(&bom).map_err(|e| e.to_string())?;
            if validate {
                let val = validate_cyclonedx_1_5_sbom(&rendered);
                if !val.valid {
                    return Err(format!(
                        "generated CycloneDX 1.5 SBOM failed validation: {}",
                        val.issues.join("; ")
                    ));
                }
            }
            if let Some(out_path) = output {
                fs::write(&out_path, &rendered)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
                println!(
                    "Wrote CycloneDX 1.5 SBOM ({} components) to {}",
                    bom.components.len(),
                    out_path.display()
                );
            } else {
                println!("{rendered}");
            }
            Ok(())
        }
        Some(Command::InspectXcarchive(args)) => {
            let InspectXcarchiveCmdArgs {
                path,
                no_require_appex_privacy,
                no_require_dsym,
                allow_get_task_allow,
                max_mb,
                json,
            } = *args;
            let opts = XcarchiveOptions {
                require_app_privacy_manifest: true,
                require_appex_privacy_manifest: !no_require_appex_privacy,
                require_dsym_match: !no_require_dsym,
                allow_get_task_allow,
            };
            let report = if path.is_dir() {
                inspect_xcarchive_dir(&path, &opts).map_err(|e| e.to_string())?
            } else {
                let bytes = fs::read(&path)
                    .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
                let cap = max_mb.saturating_mul(1024 * 1024);
                let limits = ZipLimits {
                    max_total_uncompressed_bytes: cap,
                    max_entry_uncompressed_bytes: cap,
                    ..ZipLimits::default()
                };
                inspect_xcarchive_zip_bytes(&bytes, limits, &opts).map_err(|e| e.to_string())?
            };
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    ".xcarchive {} ({} v{} [{}]) — {} extensions, {} watch apps, {} dSYMs: {}",
                    report.app.bundle_name,
                    report
                        .app
                        .bundle_identifier
                        .as_deref()
                        .unwrap_or("<unknown>"),
                    report.app.short_version.as_deref().unwrap_or("?"),
                    report.app.build_version.as_deref().unwrap_or("?"),
                    report.extensions.len(),
                    report.watch_apps.len(),
                    report.dsyms.len(),
                    if report.valid { "VALID" } else { "INVALID" }
                );
                for err in &report.errors {
                    println!("  [ERROR] {}: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  [WARN]  {}: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    ".xcarchive validation failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::ValidateStorekit(args)) => {
            let ValidateStorekitCmdArgs {
                path,
                required_locales,
                expected_currency,
                json,
            } = *args;
            let req_locales: Vec<String> = required_locales
                .as_deref()
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let opts = StoreKitValidationOptions {
                required_locales: req_locales,
                expected_currency,
            };
            let report = validate_storekit_file(&path, &opts).map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "StoreKit config ({} products, {} groups, {} subscriptions, {} offers): {}",
                    report.product_count,
                    report.subscription_group_count,
                    report.subscription_count,
                    report.offer_count,
                    if report.valid { "VALID" } else { "INVALID" }
                );
                for err in &report.errors {
                    println!("  [ERROR] {}: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  [WARN]  {}: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "StoreKit configuration audit failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::ValidateAab(args)) => {
            let ValidateAabCmdArgs {
                path,
                max_base_mb,
                max_install_time_mb,
                min_target_sdk,
                require_splits,
                max_mb,
                json,
            } = *args;
            let cap = max_mb.saturating_mul(1024 * 1024);
            let limits = ZipLimits {
                max_total_uncompressed_bytes: cap,
                max_entry_uncompressed_bytes: cap,
                ..ZipLimits::default()
            };
            let max_base_bytes = match max_base_mb {
                Some(mb) if mb.is_finite() && mb > 0.0 => (mb * 1024.0 * 1024.0) as usize,
                Some(other) => {
                    return Err(format!("invalid --max-base-mb value: {other}"));
                }
                None => DEFAULT_PLAY_MAX_BASE_BYTES,
            };
            let max_install_time_bytes = match max_install_time_mb {
                Some(mb) if mb.is_finite() && mb > 0.0 => (mb * 1024.0 * 1024.0) as usize,
                Some(other) => {
                    return Err(format!("invalid --max-install-time-mb value: {other}"));
                }
                None => DEFAULT_PLAY_MAX_INSTALL_TIME_BYTES,
            };
            let opts = AabBudgetOptions {
                min_target_sdk: i64::from(min_target_sdk),
                max_base_bytes,
                max_install_time_bytes,
                require_abi_splits: require_splits,
                require_density_splits: require_splits,
                require_language_splits: require_splits,
                require_64bit_abi: true,
            };
            let report = validate_aab_feature_delivery_file(&path, limits, &opts)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "AAB {} ({} modules, base={}B/{}B, install-time={}B/{}B, on-demand={}B): {}",
                    report
                        .base_report
                        .manifest
                        .package_name
                        .as_deref()
                        .unwrap_or("<unknown>"),
                    report.modules.len(),
                    report.base_download_bytes,
                    report.max_base_bytes,
                    report.install_time_download_bytes,
                    report.max_install_time_bytes,
                    report.on_demand_download_bytes,
                    if report.valid { "VALID" } else { "INVALID" }
                );
                for err in &report.errors {
                    println!("  [ERROR] {}: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  [WARN]  {}: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "AAB Play Feature Delivery validation failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::CiGen(args)) => {
            let CiGenCmdArgs {
                provider,
                fastfile,
                default_branch,
                workflow_name,
                xcode_version,
                java_version,
                output,
                json,
            } = *args;
            let prov = CiGenProvider::parse_str(&provider).map_err(|e| e.to_string())?;
            let ff_path = resolve_fastfile_path(fastfile.as_deref())?;
            let opts = CiGenOptions {
                provider: prov,
                workflow_name,
                default_branch,
                xcode_version,
                java_version,
                fastlane_rs_version: env!("CARGO_PKG_VERSION").to_string(),
                ios_signing_override: None,
                android_signing_override: None,
            };
            let result =
                generate_ci_workflow_from_file(&ff_path, &opts).map_err(|e| e.to_string())?;
            validate_generated_workflow(&result).map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?;
                println!("{out}");
            } else if let Some(out_path) = output {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            format!("failed creating directory {}: {e}", parent.display())
                        })?;
                    }
                }
                fs::write(&out_path, &result.yaml)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
                println!(
                    "Wrote {:?} CI workflow ({} lanes, {} pinned actions) to {}",
                    result.provider,
                    result.inspection.lanes.len(),
                    result.pinned_actions.len(),
                    out_path.display()
                );
            } else {
                print!("{}", result.yaml);
            }
            Ok(())
        }
        Some(Command::ValidateSigning(args)) => {
            let ValidateSigningCmdArgs {
                profile,
                channel,
                xcarchive,
                info_plist,
                entitlements,
                bundle_id,
                team_id,
                device_udids,
                aps_env,
                associated_domains,
                app_groups,
                keychain_groups,
                cert_thumbprint,
                require_explicit_app_id,
                expiry_warning_days,
                now_unix,
                json,
            } = *args;
            let dist_channel =
                DistributionChannel::parse_str(&channel).map_err(|e| e.to_string())?;
            let target = SigningMatrixTarget {
                channel: dist_channel,
                now_unix: now_unix.unwrap_or_else(|| now_unix_secs() as i64),
                expiry_warning_days,
                bundle_id,
                team_id,
                app_entitlements: None,
                required_devices: device_udids,
                require_explicit_app_id,
                required_aps_environment: aps_env,
                required_associated_domains: associated_domains,
                required_app_groups: app_groups,
                required_keychain_groups: keychain_groups,
                expected_cert_thumbprint: cert_thumbprint,
                target_name: None,
            };
            let report = validate_signing_paths(
                profile.as_deref(),
                xcarchive.as_deref(),
                info_plist.as_deref(),
                entitlements.as_deref(),
                &target,
            )
            .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "Signing Matrix ({}): {} — profile '{}' (UUID {}, channel={}, certs={}, devices={}, errors={}, warnings={})",
                    report.target_channel.as_str(),
                    if report.valid { "VALID" } else { "FAILED" },
                    report.profile.name,
                    report.profile.uuid,
                    report.profile.channel.as_str(),
                    report.profile.developer_certificates.len(),
                    report.profile.provisioned_devices.len(),
                    report.errors.len(),
                    report.warnings.len()
                );
                for err in &report.errors {
                    println!("  ERROR [{}]: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "signing matrix validation failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::ValidateScreenshots(args)) => {
            let ValidateScreenshotsCmdArgs {
                platform,
                dir,
                required_locales,
                required_slots,
                min_per_locale,
                require_feature_graphic,
                require_icon,
                allow_play_2_to_1,
                json,
            } = *args;
            let plat = ScreenshotPlatform::parse_str(&platform).map_err(|e| e.to_string())?;
            let req_locales = required_locales
                .as_deref()
                .map(|s| {
                    s.split(',')
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let req_slots = required_slots
                .as_deref()
                .map(|s| {
                    s.split(',')
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let opts = ScreenshotValidationOptions {
                required_locales: req_locales,
                required_slots: req_slots,
                min_screenshots_per_locale: min_per_locale,
                require_feature_graphic,
                require_icon,
                allow_play_2_to_1_aspect: allow_play_2_to_1,
                max_file_size_bytes: None,
            };
            let report = validate_screenshots_dir(plat, &dir, &opts).map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "Screenshot Preflight ({}): {} — {}/{} valid assets across {} locale(s) ({} errors, {} warnings)",
                    report.platform.as_str(),
                    if report.valid { "VALID" } else { "FAILED" },
                    report.valid_assets,
                    report.total_assets,
                    report.locales_found.len(),
                    report.errors.len(),
                    report.warnings.len()
                );
                for err in &report.errors {
                    println!("  ERROR [{}]: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "screenshot preflight failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::Train { action }) => match action {
            TrainSubcommand::Init {
                train_id,
                platform,
                version,
                build,
                stages,
                start,
                out,
            } => {
                let mut policy = ReleaseTrainPolicy::default();
                if let Some(ref csv) = stages {
                    let parsed_stages: Result<Vec<f64>, String> = csv
                        .split(',')
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .map(|s| {
                            s.parse::<f64>()
                                .map_err(|_| format!("invalid stage percentage '{s}'"))
                        })
                        .collect();
                    policy.stages_pct = parsed_stages?;
                }
                let train = if start {
                    ReleaseTrain::start_at_first_stage(train_id, platform, version, build, policy)
                        .map_err(|e| e.to_string())?
                } else {
                    ReleaseTrain::new(train_id, platform, version, build, policy)
                        .map_err(|e| e.to_string())?
                };
                let serialized = serde_json::to_string_pretty(&train).map_err(|e| e.to_string())?;
                if let Some(out_path) = out {
                    fs::write(&out_path, &serialized)
                        .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
                    println!(
                        "Initialized release train '{}' ({} at {:.1}%) -> {}",
                        train.train_id,
                        train.state.as_str(),
                        train.current_rollout_pct,
                        out_path.display()
                    );
                } else {
                    println!("{serialized}");
                }
                Ok(())
            }
            TrainSubcommand::Evaluate {
                state,
                telemetry,
                signing_key,
                es256_key_file,
                out,
                json,
            } => {
                let state_str = fs::read_to_string(&state)
                    .map_err(|e| format!("failed reading {}: {e}", state.display()))?;
                let mut train: ReleaseTrain = serde_json::from_str(&state_str)
                    .map_err(|e| format!("invalid release-train state JSON: {e}"))?;
                let telem_str = fs::read_to_string(&telemetry)
                    .map_err(|e| format!("failed reading {}: {e}", telemetry.display()))?;
                let snap: StageTelemetry = serde_json::from_str(&telem_str)
                    .map_err(|e| format!("invalid telemetry JSON: {e}"))?;

                let key = if let Some(key_path) = es256_key_file {
                    let pem = fs::read_to_string(&key_path)
                        .map_err(|e| format!("failed reading {}: {e}", key_path.display()))?;
                    AuditSigningKey::Es256PrivateKeyPem(pem)
                } else {
                    let secret = signing_key
                        .or_else(|| std::env::var("RELEASE_TRAIN_SIGNING_KEY").ok())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            "missing audit signing key: pass --signing-key, --es256-key-file, or set RELEASE_TRAIN_SIGNING_KEY".to_string()
                        })?;
                    AuditSigningKey::HmacSha256(secret)
                };

                let eval =
                    evaluate_train_step(&mut train, &snap, &key).map_err(|e| e.to_string())?;

                if let Some(out_path) = out {
                    let updated_json =
                        serde_json::to_string_pretty(&train).map_err(|e| e.to_string())?;
                    fs::write(&out_path, updated_json)
                        .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
                }

                if json {
                    let payload = serde_json::json!({
                        "evaluation": eval,
                        "train": train,
                    });
                    let rendered =
                        serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
                    println!("{rendered}");
                } else {
                    println!(
                        "Train '{}': {} ({} {:.1}% -> {} {:.1}%, audit seq #{}, sha256={}..)",
                        train.train_id,
                        eval.decision.as_str(),
                        eval.from_state.as_str(),
                        eval.from_rollout_pct,
                        eval.to_state.as_str(),
                        eval.to_rollout_pct,
                        eval.audit_entry.payload.seq,
                        eval.audit_entry
                            .entry_sha256
                            .get(..12)
                            .unwrap_or(&eval.audit_entry.entry_sha256)
                    );
                    for reason in &eval.reasons {
                        println!("  - {reason}");
                    }
                }

                if matches!(eval.decision, TrainDecision::Halt | TrainDecision::Rollback) {
                    return Err(format!(
                        "release train '{}' triggered {}",
                        train.train_id,
                        eval.decision.as_str()
                    ));
                }
                Ok(())
            }
            TrainSubcommand::VerifyAudit {
                state,
                signing_key,
                es256_pub_file,
                json,
            } => {
                let state_str = fs::read_to_string(&state)
                    .map_err(|e| format!("failed reading {}: {e}", state.display()))?;
                let train: ReleaseTrain = serde_json::from_str(&state_str)
                    .map_err(|e| format!("invalid release-train state JSON: {e}"))?;

                let vkey = if let Some(pub_path) = es256_pub_file {
                    let pem = fs::read_to_string(&pub_path)
                        .map_err(|e| format!("failed reading {}: {e}", pub_path.display()))?;
                    AuditVerificationKey::Es256PublicKeyPem(pem)
                } else {
                    let secret = signing_key
                        .or_else(|| std::env::var("RELEASE_TRAIN_SIGNING_KEY").ok())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            "missing audit verification key: pass --signing-key, --es256-pub-file, or set RELEASE_TRAIN_SIGNING_KEY".to_string()
                        })?;
                    AuditVerificationKey::HmacSha256(secret)
                };

                let report = verify_audit_trail(&train.audit_trail, &vkey);
                if json {
                    let rendered =
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                    println!("{rendered}");
                } else {
                    println!(
                        "Audit Trail ({}): {} ({} entries verified, head={}..)",
                        train.train_id,
                        if report.valid { "VALID" } else { "TAMPERED" },
                        report.entries_verified,
                        report.head_sha256.get(..12).unwrap_or(&report.head_sha256)
                    );
                    for err in &report.errors {
                        println!("  ERROR: {err}");
                    }
                }
                if !report.valid {
                    return Err(format!(
                        "audit trail verification failed with {} error(s)",
                        report.errors.len()
                    ));
                }
                Ok(())
            }
        },
        Some(Command::InspectIpa { path, max_mb, json }) => {
            let cap = max_mb.saturating_mul(1024 * 1024);
            let limits = ZipLimits {
                max_total_uncompressed_bytes: cap,
                max_entry_uncompressed_bytes: cap,
                ..ZipLimits::default()
            };
            let report = inspect_ipa_detailed_file(&path, limits).map_err(|e| e.to_string())?;
            if json {
                let rendered = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{rendered}");
            } else {
                println!(
                    "IPA Preflight ({}): {} | {} v{} ({}) | archs=[{}] | frameworks={} | extensions={} | archive={} B (uncompressed={} B)",
                    report.app_bundle_name,
                    if report.valid { "PASS" } else { "FAIL" },
                    report.bundle_identifier.as_deref().unwrap_or("<unknown>"),
                    report.short_version.as_deref().unwrap_or("?"),
                    report.build_version.as_deref().unwrap_or("?"),
                    report.architectures.join(", "),
                    report.frameworks.len(),
                    report.extensions.len(),
                    report.archive_bytes,
                    report.total_uncompressed_bytes
                );
                for c in &report.size_breakdown {
                    println!(
                        "  size {:<24}: {:>4} file(s), compressed={:>10} B, uncompressed={:>10} B",
                        c.category, c.file_count, c.compressed_bytes, c.uncompressed_bytes
                    );
                }
                for err in &report.errors {
                    println!("  ERROR [{}]: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "IPA preflight failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::InspectApk {
            path,
            min_target_sdk,
            max_mb,
            json,
        }) => {
            let cap = max_mb.saturating_mul(1024 * 1024);
            let limits = ZipLimits {
                max_total_uncompressed_bytes: cap,
                max_entry_uncompressed_bytes: cap,
                ..ZipLimits::default()
            };
            let report = inspect_apk_detailed_file(&path, min_target_sdk, limits)
                .map_err(|e| e.to_string())?;
            if json {
                let rendered = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{rendered}");
            } else {
                println!(
                    "APK Preflight ({}): {} | version={} ({}) | minSdk={:?} targetSdk={:?} | schemes=[{}] | abis=[{}] | perms={} (dangerous={}) | archive={} B",
                    report.package_name.as_deref().unwrap_or("<unknown>"),
                    if report.valid { "PASS" } else { "FAIL" },
                    report.version_name.as_deref().unwrap_or("?"),
                    report.version_code.map(|v| v.to_string()).unwrap_or_else(|| "?".to_string()),
                    report.min_sdk_version,
                    report.target_sdk_version,
                    report.signing.schemes.join(", "),
                    report.native_abis.join(", "),
                    report.permissions.len(),
                    report.dangerous_permissions.len(),
                    report.archive_bytes
                );
                for c in &report.size_breakdown {
                    println!(
                        "  size {:<16}: {:>4} file(s), compressed={:>10} B, uncompressed={:>10} B",
                        c.category, c.file_count, c.compressed_bytes, c.uncompressed_bytes
                    );
                }
                for err in &report.errors {
                    println!("  ERROR [{}]: {}", err.code, err.message);
                }
                for warn in &report.warnings {
                    println!("  WARN  [{}]: {}", warn.code, warn.message);
                }
            }
            if !report.valid {
                return Err(format!(
                    "APK preflight failed with {} error(s)",
                    report.errors.len()
                ));
            }
            Ok(())
        }
        Some(Command::DiffBuilds(args)) => {
            let cap = args.max_mb.saturating_mul(1024 * 1024);
            let limits = ZipLimits {
                max_total_uncompressed_bytes: cap,
                max_entry_uncompressed_bytes: cap,
                ..ZipLimits::default()
            };
            let opts = BuildDiffOptions {
                max_size_delta_mb: args.max_size_delta_mb,
                fail_on_new_dangerous_permissions: !args.allow_new_dangerous_permissions,
                fail_on_dropped_abis: !args.allow_dropped_abis,
                fail_on_min_os_bump: args.fail_on_min_os_bump,
            };
            let report = diff_builds_files(&args.old_build, &args.new_build, &opts, limits)
                .map_err(|e| e.to_string())?;
            if args.json {
                let rendered = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{rendered}");
            } else {
                println!(
                    "Build Diff (.{}): {} | delta={:+} B ({:+.4} MiB) | new_dangerous_perms={} | dropped_abis=[{}] | errors={} warnings={}",
                    report.artifact_kind.as_str(),
                    if report.passed { "PASS" } else { "FAIL" },
                    report.archive_delta_bytes,
                    report.archive_delta_mb,
                    report.added_dangerous_permissions.len(),
                    report.dropped_abis.join(", "),
                    report.error_count,
                    report.warning_count
                );
                for cd in &report.component_diffs {
                    println!(
                        "  component {:<24}: compressed {:+10} B | uncompressed {:+10} B",
                        cd.category, cd.compressed_delta_bytes, cd.uncompressed_delta_bytes
                    );
                }
                for f in &report.findings {
                    println!("  {:?} [{}]: {}", f.severity, f.code, f.message);
                }
            }
            if !report.passed {
                return Err(format!(
                    "diff-builds gate failed with {} error(s)",
                    report.error_count
                ));
            }
            Ok(())
        }
        Some(Command::Retrace(args)) => {
            let mapping = parse_proguard_mapping_file(&args.mapping).map_err(|e| e.to_string())?;
            let trace_input = if let Some(ref trace_path) = args.trace {
                fs::read_to_string(trace_path)
                    .map_err(|e| format!("failed reading {}: {e}", trace_path.display()))?
            } else {
                use std::io::Read;
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed reading stack trace from stdin: {e}"))?;
                buf
            };
            let report = retrace_stack_trace(&mapping, &trace_input).map_err(|e| e.to_string())?;
            let rendered = if args.json {
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            } else {
                report.retraced_trace.clone()
            };
            if let Some(ref out_path) = args.output {
                fs::write(out_path, &rendered)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            Ok(())
        }
        Some(Command::Audit(args)) => {
            let cap = args.max_mb.saturating_mul(1024 * 1024);
            let limits = ZipLimits {
                max_total_uncompressed_bytes: cap,
                max_entry_uncompressed_bytes: cap,
                ..ZipLimits::default()
            };
            let channel =
                DistributionChannel::parse_str(&args.channel).map_err(|e| e.to_string())?;
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(1_760_000_000);
            let signing_target = args.profile.as_ref().map(|_| SigningMatrixTarget {
                channel,
                now_unix,
                expiry_warning_days: DEFAULT_EXPIRY_WARNING_DAYS,
                bundle_id: args.bundle_id.clone(),
                team_id: args.team_id.clone(),
                app_entitlements: None,
                required_devices: Vec::new(),
                require_explicit_app_id: false,
                required_aps_environment: None,
                required_associated_domains: Vec::new(),
                required_app_groups: Vec::new(),
                required_keychain_groups: Vec::new(),
                expected_cert_thumbprint: None,
                target_name: None,
            });
            let mut deps_options = DependencyAuditOptions::default();
            if let Some(ref denied) = args.deny_licenses {
                deps_options.deny_licenses = denied
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            let diff_options = BuildDiffOptions {
                max_size_delta_mb: args.max_size_delta_mb,
                ..BuildDiffOptions::default()
            };
            let opts = UnifiedAuditOptions {
                project_dir: args.path.clone(),
                signing_profile: args.profile.clone(),
                signing_target,
                privacy_manifest: args.privacy_manifest.clone(),
                deps_files: args.deps_files.clone(),
                deps_dir: args.deps_dir.clone(),
                deps_options,
                storekit: args.storekit.clone(),
                storekit_options: StoreKitValidationOptions::default(),
                ios_screenshots: args.ios_screenshots.clone(),
                ios_screenshots_options: ScreenshotValidationOptions::default(),
                android_screenshots: args.android_screenshots.clone(),
                android_screenshots_options: ScreenshotValidationOptions::default(),
                ipa: args.ipa.clone(),
                apk: args.apk.clone(),
                aab: args.aab.clone(),
                aab_budget: AabBudgetOptions::default(),
                diff_old_build: args.old_build.clone(),
                diff_new_build: args.new_build.clone(),
                diff_options,
                l10n_dir: args.l10n.clone(),
                l10n_files: Vec::new(),
                l10n_options: L10nAuditOptions::default(),
                deeplinks: if args.aasa.is_some() || args.assetlinks.is_some() {
                    Some(DeepLinkVerifyPaths {
                        aasa_path: args.aasa.clone(),
                        assetlinks_path: args.assetlinks.clone(),
                        profile_path: args.profile.clone(),
                        team_id: args.team_id.clone(),
                        bundle_id: args.bundle_id.clone(),
                        fail_on_warnings: args.fail_on_warnings,
                        ..DeepLinkVerifyPaths::default()
                    })
                } else {
                    None
                },
                min_target_sdk: args.min_target_sdk,
                zip_limits: limits,
                fail_on_warnings: args.fail_on_warnings,
            };
            let redactor = SecretRedactor::from_process_env();
            let report =
                run_unified_audit_from_files(&opts, Some(&redactor)).map_err(|e| e.to_string())?;
            let sarif_check = validate_sarif_2_1_0(&report.sarif);
            if !sarif_check.valid {
                return Err(format!(
                    "internal SARIF 2.1.0 validation failed: {}",
                    sarif_check.errors.join("; ")
                ));
            }
            let fmt = args.format.trim().to_ascii_lowercase();
            let rendered = match fmt.as_str() {
                "sarif" => {
                    serde_json::to_string_pretty(&report.sarif).map_err(|e| e.to_string())?
                }
                "json" => serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
                "text" => {
                    let mut lines = vec![format!(
                        "Unified Mobile Audit: {} | domains=[{}] | errors={} warnings={} notes={}",
                        if report.passed { "PASS" } else { "FAIL" },
                        report.domains_checked.join(", "),
                        report.error_count,
                        report.warning_count,
                        report.note_count
                    )];
                    for f in &report.findings {
                        lines.push(format!(
                            "  [{:?}] {} ({}) {}: {}",
                            f.level, f.rule_id, f.domain, f.uri, f.message
                        ));
                    }
                    lines.join("\n")
                }
                other => {
                    return Err(format!(
                        "unsupported --format '{other}' (expected sarif, json, or text)"
                    ));
                }
            };
            if let Some(ref out_path) = args.output {
                fs::write(out_path, &rendered)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            if !report.passed {
                return Err(format!(
                    "unified mobile audit failed with {} error(s) and {} warning(s)",
                    report.error_count, report.warning_count
                ));
            }
            Ok(())
        }
        Some(Command::ValidateL10n(args)) => {
            let mut l10n_opts = L10nAuditOptions {
                source_locale: args.source_locale.clone(),
                fail_on_warnings: args.fail_on_warnings,
                ..L10nAuditOptions::default()
            };
            if let Some(ref req) = args.required_locales {
                l10n_opts.required_locales = req
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            for rule in &args.max_lens {
                let (k, v) = rule.split_once('=').ok_or_else(|| {
                    format!("invalid --max-len '{rule}' (expected KEY=MAX_CHARS)")
                })?;
                let limit = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-len integer '{v}' for key '{k}'"))?;
                l10n_opts
                    .max_length_rules
                    .insert(k.trim().to_string(), limit);
            }

            let root_dir = if args.path.is_none() && args.files.is_empty() {
                Some(PathBuf::from("."))
            } else {
                args.path.clone()
            };

            let (_catalog, report) = audit_l10n_from_paths(
                root_dir.as_deref(),
                &args.files,
                args.ios_metadata.as_deref(),
                args.android_metadata.as_deref(),
                l10n_opts,
            )
            .map_err(|e| e.to_string())?;

            let fmt = if args.json {
                "json".to_string()
            } else {
                args.format.trim().to_ascii_lowercase()
            };
            let redactor = SecretRedactor::from_process_env();
            let rendered = match fmt.as_str() {
                "sarif" => {
                    let sarif = l10n_report_to_sarif(&report, Some(&redactor));
                    let check = validate_sarif_2_1_0(&sarif);
                    if !check.valid {
                        return Err(format!(
                            "internal SARIF 2.1.0 validation failed: {}",
                            check.errors.join("; ")
                        ));
                    }
                    serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())?
                }
                "json" => serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
                "text" => {
                    let mut lines = vec![format!(
                        "Localization Audit: {} | source={} | locales=[{}] | errors={} warnings={} notes={}",
                        if report.passed { "PASS" } else { "FAIL" },
                        report.source_locale,
                        report.locales_checked.join(", "),
                        report.error_count,
                        report.warning_count,
                        report.note_count
                    )];
                    for iss in report
                        .errors
                        .iter()
                        .chain(report.warnings.iter())
                        .chain(report.notes.iter())
                    {
                        lines.push(format!(
                            "  [{:?}] {} {}: {}",
                            iss.severity, iss.code, iss.source_file, iss.message
                        ));
                    }
                    lines.join("\n")
                }
                other => {
                    return Err(format!(
                        "unsupported --format '{other}' (expected text, json, or sarif)"
                    ));
                }
            };
            if let Some(ref out_path) = args.output {
                fs::write(out_path, &rendered)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            if !report.passed {
                return Err(format!(
                    "localization audit failed with {} error(s) and {} warning(s)",
                    report.error_count, report.warning_count
                ));
            }
            Ok(())
        }
        Some(Command::ExportXliff(args)) => {
            let root_dir = if args.path.is_none() && args.files.is_empty() {
                Some(PathBuf::from("."))
            } else {
                args.path.clone()
            };
            let default_loc = args.source_locale.as_deref().unwrap_or("en");
            let catalog = load_l10n_from_paths(root_dir.as_deref(), &args.files, default_loc)
                .map_err(|e| e.to_string())?;
            let xliff_opts = XliffExportOptions {
                source_language: args.source_locale.clone(),
                target_language: args.target_locale.clone(),
                untranslated_only: args.untranslated_only,
                include_non_translatable: false,
                tool_version: env!("CARGO_PKG_VERSION").to_string(),
            };
            let exported = export_xliff_1_2(&catalog, &xliff_opts).map_err(|e| e.to_string())?;
            let check = validate_xliff_1_2(&exported.xml);
            if !check.valid {
                return Err(format!(
                    "internal XLIFF 1.2 validation failed: {}",
                    check.errors.join("; ")
                ));
            }
            if let Some(ref out_path) = args.output {
                fs::write(out_path, &exported.xml)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
            }
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&exported).map_err(|e| e.to_string())?
                );
            } else if args.output.is_none() {
                print!("{}", exported.xml);
            } else if let Some(ref out_path) = args.output {
                println!(
                    "Exported XLIFF 1.2 ({} -> {}): {} files, {} trans-units ({} translated, {} needs-translation) -> {}",
                    exported.source_language,
                    exported.target_language,
                    exported.file_count,
                    exported.trans_unit_count,
                    exported.translated_count,
                    exported.needs_translation_count,
                    out_path.display()
                );
            }
            Ok(())
        }
        Some(Command::ValidateDeeplinks(args)) => {
            let paths = DeepLinkVerifyPaths {
                aasa_path: args.aasa.clone(),
                assetlinks_path: args.assetlinks.clone(),
                profile_path: args.profile.clone(),
                entitlements_path: args.entitlements.clone(),
                info_plist_path: args.info_plist.clone(),
                android_manifest_path: args.android_manifest.clone(),
                team_id: args.team_id.clone(),
                bundle_id: args.bundle_id.clone(),
                package_name: args.package_name.clone(),
                expected_domains: args.domains.clone(),
                expected_sha256_fingerprints: args.cert_sha256.clone(),
                test_urls: args.test_urls.clone(),
                fail_on_warnings: args.fail_on_warnings,
            };
            let report = verify_deeplinks_from_paths(&paths).map_err(|e| e.to_string())?;
            let fmt = if args.json {
                "json".to_string()
            } else {
                args.format.trim().to_ascii_lowercase()
            };
            let redactor = SecretRedactor::from_process_env();
            let rendered = match fmt.as_str() {
                "sarif" => {
                    let sarif = deeplinks_report_to_sarif(&report, Some(&redactor));
                    let check = validate_sarif_2_1_0(&sarif);
                    if !check.valid {
                        return Err(format!(
                            "internal SARIF 2.1.0 validation failed: {}",
                            check.errors.join("; ")
                        ));
                    }
                    serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())?
                }
                "json" => serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
                "text" => {
                    let mut lines = vec![format!(
                        "Deep-Link Verification: {} | errors={} warnings={} notes={} | urls_tested={}",
                        if report.passed { "PASS" } else { "FAIL" },
                        report.error_count,
                        report.warning_count,
                        report.note_count,
                        report.url_simulations.len()
                    )];
                    for iss in report
                        .errors
                        .iter()
                        .chain(report.warnings.iter())
                        .chain(report.notes.iter())
                    {
                        lines.push(format!(
                            "  [{:?}] {} ({}) {}: {}",
                            iss.severity, iss.code, iss.platform, iss.source_file, iss.message
                        ));
                    }
                    for sim in &report.url_simulations {
                        if let Some(ref ios) = sim.ios {
                            lines.push(format!(
                                "  [iOS] {} -> matched={} ({})",
                                sim.url, ios.matched, ios.reason
                            ));
                        }
                        if let Some(ref andr) = sim.android {
                            lines.push(format!(
                                "  [Android] {} -> matched={} verified={} ({})",
                                sim.url, andr.matched, andr.verified_app_link, andr.reason
                            ));
                        }
                    }
                    lines.join("\n")
                }
                other => {
                    return Err(format!(
                        "unsupported --format '{other}' (expected text, json, or sarif)"
                    ));
                }
            };
            if let Some(ref out_path) = args.output {
                fs::write(out_path, &rendered)
                    .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            if !report.passed {
                return Err(format!(
                    "deep-link verification failed with {} error(s) and {} warning(s)",
                    report.error_count, report.warning_count
                ));
            }
            Ok(())
        }
        None => {
            let (Some(platform), Some(lane)) = (cli.platform, cli.lane) else {
                println!(
                    "fastlane-rs v{} — run `fastlane-rs --help` for usage.",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            };

            let path = resolve_fastfile_path(cli.fastfile.as_deref())?;
            let work_dir = path.parent().map(Path::to_path_buf);
            let parsed = if let (Some(dir), Some(file_name)) = (
                work_dir.as_ref().filter(|d| !d.as_os_str().is_empty()),
                path.file_name().and_then(|s| s.to_str()),
            ) {
                load_fastfile_with_imports(dir, file_name).map_err(|e| e.to_string())?
            } else {
                let src = fs::read_to_string(&path)
                    .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
                parse_fastfile(&src).map_err(|e| e.to_string())?
            };
            let (flavors, cli_overrides) = split_env_args(&cli.envs);
            let base_env: BTreeMap<String, String> = std::env::vars().collect();

            let mut search_dirs: Vec<&Path> = Vec::new();
            if let Some(ref wd) = work_dir {
                search_dirs.push(wd.as_path());
                if let Some(parent) = wd.parent() {
                    search_dirs.push(parent);
                }
            }
            let mut env = load_fastlane_dotenv(&search_dirs, &base_env, &flavors)
                .map_err(|e| e.to_string())?;
            for (k, v) in cli_overrides {
                env.insert(k, v);
            }

            let mut options = BTreeMap::new();
            for (k, v) in parse_kv_pairs(&cli.options)? {
                let val = if v == "true" {
                    Value::Bool(true)
                } else if v == "false" {
                    Value::Bool(false)
                } else if let Ok(n) = v.parse::<i64>() {
                    Value::Int(n)
                } else {
                    Value::String(v)
                };
                options.insert(k, val);
            }

            let appfile = work_dir
                .as_ref()
                .map(|d| d.join("Appfile"))
                .filter(|p| p.exists())
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| parse_appfile(&s).ok());
            let matchfile = work_dir
                .as_ref()
                .map(|d| d.join("Matchfile"))
                .filter(|p| p.exists())
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| parse_matchfile(&s).ok());
            let deliverfile = work_dir
                .as_ref()
                .map(|d| d.join("Deliverfile"))
                .filter(|p| p.exists())
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| parse_deliverfile(&s).ok());
            let gymfile = work_dir
                .as_ref()
                .map(|d| d.join("Gymfile"))
                .filter(|p| p.exists())
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| parse_gymfile(&s).ok());
            let scanfile = work_dir
                .as_ref()
                .map(|d| d.join("Scanfile"))
                .filter(|p| p.exists())
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| parse_scanfile(&s).ok());
            let supplyfile = work_dir
                .as_ref()
                .map(|d| d.join("Supplyfile"))
                .filter(|p| p.exists())
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| parse_supplyfile(&s).ok());
            let snapfile = work_dir
                .as_ref()
                .map(|d| d.join("Snapfile"))
                .filter(|p| p.exists())
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| parse_snapfile(&s).ok());
            let pluginfile = work_dir
                .as_ref()
                .map(|d| d.join("Pluginfile"))
                .filter(|p| p.exists())
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| parse_pluginfile(&s).ok());

            let cfg = ExecutionConfig {
                dry_run: cli.dry_run,
                env,
                options,
                work_dir,
                appfile,
                matchfile,
                deliverfile,
                gymfile,
                scanfile,
                supplyfile,
                snapfile,
                pluginfile,
                asc_base_url: None,
                gplay_base_url: None,
            };

            let trace = execute_fastfile(&parsed, Some(&platform), &lane, &cfg)
                .map_err(|e| e.to_string())?;

            if cli.json {
                let out = serde_json::to_string_pretty(&trace).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                let mode = if trace.dry_run { " [dry-run]" } else { "" };
                println!(
                    "Lane {}:{} ({} steps){mode}",
                    trace.platform,
                    trace.lane,
                    trace.steps.len()
                );
                for (idx, step) in trace.steps.iter().enumerate() {
                    println!(
                        "  {:>2}. [{:?}] {} ({:?})",
                        idx + 1,
                        step.phase,
                        step.action,
                        step.status
                    );
                }
                if let Some(ref err) = trace.error {
                    return Err(format!("lane failed: {err}"));
                }
            }
            if !trace.succeeded {
                return Err(trace
                    .error
                    .unwrap_or_else(|| "lane execution failed".to_string()));
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let redactor = SecretRedactor::from_process_env();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {}", redactor.redact_str(&msg));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_platform_and_lane_with_flags() {
        let cli = Cli::try_parse_from([
            "fastlane-rs",
            "ios",
            "beta",
            "--fastfile",
            "fastlane/Fastfile",
            "--dry-run",
            "--env",
            "staging",
            "--env",
            "CI=true",
            "--env",
            "APP_ID=com.example.app",
            "--json",
        ])
        .expect("parse platform lane");
        assert!(cli.command.is_none());
        assert_eq!(cli.platform.as_deref(), Some("ios"));
        assert_eq!(cli.lane.as_deref(), Some("beta"));
        assert!(cli.dry_run);
        assert!(cli.json);
        let (flavors, kvs) = split_env_args(&cli.envs);
        assert_eq!(flavors, vec!["staging"]);
        assert_eq!(kvs.get("CI").map(String::as_str), Some("true"));
        assert_eq!(
            kvs.get("APP_ID").map(String::as_str),
            Some("com.example.app")
        );
    }

    #[test]
    fn cli_parses_lanes_subcommand() {
        let cli = Cli::try_parse_from(["fastlane-rs", "lanes", "--fastfile", "Fastfile"])
            .expect("parse lanes");
        assert!(matches!(cli.command, Some(Command::Lanes { .. })));
    }

    #[test]
    fn cli_parses_bump_plist_subcommand() {
        let cli = Cli::try_parse_from([
            "fastlane-rs",
            "bump-plist",
            "Info.plist",
            "--build-number",
            "43",
            "--version",
            "1.2.4",
        ])
        .expect("parse bump-plist");
        assert!(matches!(cli.command, Some(Command::BumpPlist { .. })));
    }

    #[test]
    fn cli_parses_bump_gradle_subcommand() {
        let cli = Cli::try_parse_from([
            "fastlane-rs",
            "bump-gradle",
            "app/build.gradle.kts",
            "--version-code",
            "101",
            "--version-name",
            "2.5.0",
        ])
        .expect("parse bump-gradle");
        assert!(matches!(cli.command, Some(Command::BumpGradle { .. })));
    }

    #[test]
    fn cli_parses_new_pass2_subcommands() {
        let c1 = Cli::try_parse_from([
            "fastlane-rs",
            "validate-metadata",
            "--platform",
            "android",
            "--json",
        ])
        .expect("validate-metadata");
        assert!(matches!(c1.command, Some(Command::ValidateMetadata { .. })));

        let c2 = Cli::try_parse_from([
            "fastlane-rs",
            "parse-log",
            "--tool",
            "xcodebuild",
            "build.log",
            "--junit",
            "junit.xml",
        ])
        .expect("parse-log");
        assert!(matches!(c2.command, Some(Command::ParseLog { .. })));

        let c3 = Cli::try_parse_from(["fastlane-rs", "inspect-profile", "app.mobileprovision"])
            .expect("inspect-profile");
        assert!(matches!(c3.command, Some(Command::InspectProfile { .. })));

        let c4 = Cli::try_parse_from([
            "fastlane-rs",
            "sign-jwt",
            "--provider",
            "asc",
            "--key-file",
            "AuthKey.p8",
            "--key-id",
            "ABC123",
            "--issuer-id",
            "ISS-1",
        ])
        .expect("sign-jwt");
        assert!(matches!(c4.command, Some(Command::SignJwt { .. })));

        let c5 = Cli::try_parse_from([
            "fastlane-rs",
            "inspect",
            "build/MyApp.ipa",
            "--max-mb",
            "16",
            "--json",
        ])
        .expect("inspect");
        assert!(matches!(
            c5.command,
            Some(Command::Inspect {
                max_mb: 16,
                json: true,
                ..
            })
        ));
    }

    #[test]
    fn cli_parses_pass4_subcommands() {
        let pbx = Cli::try_parse_from([
            "fastlane-rs",
            "pbxproj",
            "ios/App.xcodeproj",
            "--target",
            "MyApp",
            "--configuration",
            "Release",
            "--version",
            "minor",
            "--build-number",
            "increment",
            "--code-sign-style",
            "Manual",
            "--team-id",
            "TEAM123456",
            "--dry-run",
            "--json",
        ])
        .expect("parse pbxproj");
        assert!(matches!(pbx.command, Some(Command::Pbxproj { .. })));

        let vs = Cli::try_parse_from([
            "fastlane-rs",
            "verify-signing",
            "--cert",
            "dist.cer",
            "--profile",
            "AppStore.mobileprovision",
            "--bundle-id",
            "com.example.app",
            "--team-id",
            "TEAM123456",
            "--aps-env",
            "production",
            "--json",
        ])
        .expect("parse verify-signing");
        assert!(matches!(vs.command, Some(Command::VerifySigning { .. })));

        let pf = Cli::try_parse_from([
            "fastlane-rs",
            "preflight",
            "--platform",
            "ios",
            "--metadata",
            "fastlane/metadata",
            "--screenshots",
            "fastlane/screenshots",
            "--html-out",
            "build/preview.html",
            "--json",
        ])
        .expect("parse preflight");
        assert!(matches!(pf.command, Some(Command::Preflight { .. })));
    }

    #[test]
    fn cli_parses_pass5_subcommands() {
        let doc = Cli::try_parse_from([
            "fastlane-rs",
            "doctor",
            "--path",
            ".",
            "--annotations",
            "github",
            "--min-target-sdk",
            "35",
            "--json",
        ])
        .expect("parse doctor");
        assert!(matches!(
            doc.command,
            Some(Command::Doctor(ref a)) if a.min_target_sdk == 35 && a.json
        ));

        let pm = Cli::try_parse_from([
            "fastlane-rs",
            "privacy-manifest",
            "MyApp.ipa",
            "--require-app-manifest",
            "--json",
        ])
        .expect("parse privacy-manifest");
        assert!(matches!(
            pm.command,
            Some(Command::PrivacyManifest {
                require_app_manifest: true,
                json: true,
                ..
            })
        ));

        let eo = Cli::try_parse_from([
            "fastlane-rs",
            "export-options",
            "ExportOptions.plist",
            "--json",
        ])
        .expect("parse export-options");
        assert!(matches!(eo.command, Some(Command::ExportOptions { .. })));

        let va = Cli::try_parse_from(["fastlane-rs", "verify-apk", "app-release.apk", "--json"])
            .expect("parse verify-apk");
        assert!(matches!(va.command, Some(Command::VerifyApk { .. })));
    }

    #[test]
    fn cli_parses_pass6_subcommands() {
        let cov = Cli::try_parse_from([
            "fastlane-rs",
            "coverage",
            "lcov.info",
            "jacoco.xml",
            "--min-coverage",
            "85.5",
            "--min-file-coverage",
            "70",
            "--file-threshold",
            "src/payments/*=95",
            "--ignore",
            "**/Generated/**",
            "--markdown",
            "--annotations",
            "github",
        ])
        .expect("parse coverage");
        assert!(matches!(
            cov.command,
            Some(Command::Coverage(ref a)) if a.markdown
        ));

        let ai = Cli::try_parse_from([
            "fastlane-rs",
            "validate-appicon",
            "Assets.xcassets/AppIcon.appiconset",
            "--json",
        ])
        .expect("parse validate-appicon");
        assert!(matches!(
            ai.command,
            Some(Command::ValidateAppicon { json: true, .. })
        ));

        let ent = Cli::try_parse_from([
            "fastlane-rs",
            "validate-entitlements",
            "--entitlements",
            "App.entitlements",
            "--profile",
            "AppStore.mobileprovision",
            "--bundle-id",
            "com.example.app",
            "--json",
        ])
        .expect("parse validate-entitlements");
        assert!(matches!(
            ent.command,
            Some(Command::ValidateEntitlements { json: true, .. })
        ));

        let mig = Cli::try_parse_from(["fastlane-rs", "migrate", "fastlane/Fastfile", "--json"])
            .expect("parse migrate");
        assert!(matches!(
            mig.command,
            Some(Command::Migrate { json: true, .. })
        ));

        let init = Cli::try_parse_from([
            "fastlane-rs",
            "init",
            "--platform",
            "cross",
            "--app-id",
            "com.example.app",
            "--team-id",
            "TEAM123456",
            "--dry-run",
            "--json",
        ])
        .expect("parse init");
        assert!(matches!(
            init.command,
            Some(Command::Init {
                dry_run: true,
                json: true,
                ..
            })
        ));
    }

    #[test]
    fn cli_parses_pass7_subcommands_and_lanes_graph() {
        let graph = Cli::try_parse_from([
            "fastlane-rs",
            "lanes",
            "--fastfile",
            "fastlane/Fastfile",
            "--graph",
            "--format",
            "dot",
        ])
        .expect("parse lanes --graph");
        assert!(matches!(
            graph.command,
            Some(Command::Lanes { graph: true, .. })
        ));

        let vipa = Cli::try_parse_from([
            "fastlane-rs",
            "validate-ipa",
            "build/MyApp.ipa",
            "--require-export-compliance",
            "--json",
        ])
        .expect("parse validate-ipa");
        assert!(matches!(
            vipa.command,
            Some(Command::ValidateIpa {
                require_export_compliance: true,
                json: true,
                ..
            })
        ));

        let axml = Cli::try_parse_from([
            "fastlane-rs",
            "inspect-axml",
            "app/build/outputs/apk/release/app-release.apk",
            "--min-target-sdk",
            "35",
            "--json",
        ])
        .expect("parse inspect-axml");
        assert!(matches!(
            axml.command,
            Some(Command::InspectAxml {
                min_target_sdk: 35,
                json: true,
                ..
            })
        ));

        let testers = Cli::try_parse_from([
            "fastlane-rs",
            "import-testers",
            "testers.csv",
            "--group",
            "External QA",
            "--group",
            "Beta VIP",
            "--bundle-id",
            "com.example.app",
            "--dry-run",
            "--json",
        ])
        .expect("parse import-testers");
        assert!(matches!(
            testers.command,
            Some(Command::ImportTesters {
                dry_run: true,
                json: true,
                ..
            })
        ));
    }

    #[test]
    fn cli_parses_pass8_subcommands() {
        let aab = Cli::try_parse_from([
            "fastlane-rs",
            "inspect-aab",
            "app/build/outputs/bundle/release/app-release.aab",
            "--min-target-sdk",
            "35",
            "--json",
        ])
        .expect("parse inspect-aab");
        assert!(matches!(
            aab.command,
            Some(Command::InspectAab {
                min_target_sdk: 35,
                json: true,
                ..
            })
        ));

        let dsym = Cli::try_parse_from([
            "fastlane-rs",
            "verify-dsym",
            "--ipa",
            "build/App.ipa",
            "--dsym",
            "build/App.app.dSYM.zip",
            "--json",
        ])
        .expect("parse verify-dsym");
        assert!(matches!(
            dsym.command,
            Some(Command::VerifyDsym { json: true, .. })
        ));

        let diff = Cli::try_parse_from([
            "fastlane-rs",
            "diff-metadata",
            "--platform",
            "ios",
            "--metadata",
            "fastlane/metadata",
            "--remote-json",
            "remote.json",
            "--delete-stale",
            "--json",
        ])
        .expect("parse diff-metadata");
        assert!(matches!(
            diff.command,
            Some(Command::DiffMetadata {
                delete_stale: true,
                json: true,
                ..
            })
        ));

        let rn = Cli::try_parse_from([
            "fastlane-rs",
            "release-notes",
            "--current-version",
            "1.4.2",
            "--provider",
            "github",
            "--owner-repo",
            "acme/app",
            "--json",
        ])
        .expect("parse release-notes");
        assert!(matches!(
            rn.command,
            Some(Command::ReleaseNotes { json: true, .. })
        ));
    }

    #[test]
    fn cli_parses_pass9_subcommands() {
        let rios = Cli::try_parse_from([
            "fastlane-rs",
            "release-ios",
            "--app-id",
            "app-123",
            "--version-id",
            "ver-456",
            "--phased-release",
            "active",
            "--submit-review",
            "--gate-json",
            "gate.json",
            "--dry-run",
            "--json",
        ])
        .expect("parse release-ios");
        assert!(matches!(
            rios.command,
            Some(Command::ReleaseIos(ref a)) if a.submit_review && a.dry_run && a.json
        ));

        let rand = Cli::try_parse_from([
            "fastlane-rs",
            "release-android",
            "--package-name",
            "com.example.app",
            "--track",
            "production",
            "--countries",
            "US,FR,DE",
            "--user-fraction",
            "0.1",
            "--dry-run",
            "--json",
        ])
        .expect("parse release-android");
        assert!(matches!(
            rand.command,
            Some(Command::ReleaseAndroid(ref a)) if a.dry_run && a.json
        ));

        let audit = Cli::try_parse_from([
            "fastlane-rs",
            "audit-deps",
            "--file",
            "Package.resolved",
            "--file",
            "Podfile.lock",
            "--deny-licenses",
            "GPL-3.0-only,AGPL-3.0-only",
            "--annotations",
            "github",
            "--json",
        ])
        .expect("parse audit-deps");
        assert!(matches!(
            audit.command,
            Some(Command::AuditDeps { json: true, .. })
        ));

        let sbom = Cli::try_parse_from([
            "fastlane-rs",
            "sbom",
            "--app-name",
            "MyApp",
            "--app-version",
            "2.1.0",
            "--validate",
            "--output",
            "sbom.cdx.json",
        ])
        .expect("parse sbom");
        assert!(matches!(
            sbom.command,
            Some(Command::Sbom { validate: true, .. })
        ));
    }

    #[test]
    fn cli_parses_pass10_subcommands() {
        let xc = Cli::try_parse_from([
            "fastlane-rs",
            "inspect-xcarchive",
            "build/MyApp.xcarchive",
            "--allow-get-task-allow",
            "--json",
        ])
        .expect("parse inspect-xcarchive");
        assert!(matches!(
            xc.command,
            Some(Command::InspectXcarchive(ref a)) if a.allow_get_task_allow && a.json
        ));

        let sk = Cli::try_parse_from([
            "fastlane-rs",
            "validate-storekit",
            "Configuration.storekit",
            "--required-locales",
            "en_US,fr_FR",
            "--expected-currency",
            "USD",
            "--json",
        ])
        .expect("parse validate-storekit");
        assert!(matches!(
            sk.command,
            Some(Command::ValidateStorekit(ref a)) if a.json
        ));

        let aab = Cli::try_parse_from([
            "fastlane-rs",
            "validate-aab",
            "app-release.aab",
            "--max-base-mb",
            "150",
            "--max-install-time-mb",
            "200",
            "--require-splits",
            "--json",
        ])
        .expect("parse validate-aab");
        assert!(matches!(
            aab.command,
            Some(Command::ValidateAab(ref a)) if a.require_splits && a.json
        ));

        let cg = Cli::try_parse_from([
            "fastlane-rs",
            "ci-gen",
            "--provider",
            "github",
            "--fastfile",
            "fastlane/Fastfile",
            "--default-branch",
            "main",
            "--json",
        ])
        .expect("parse ci-gen");
        assert!(matches!(
            cg.command,
            Some(Command::CiGen(ref a)) if a.json
        ));
    }

    #[test]
    fn cli_parses_pass11_subcommands() {
        let vs = Cli::try_parse_from([
            "fastlane-rs",
            "validate-signing",
            "--profile",
            "AppStore.mobileprovision",
            "--channel",
            "app-store",
            "--xcarchive",
            "build/MyApp.xcarchive",
            "--bundle-id",
            "com.example.app",
            "--team-id",
            "TEAM123456",
            "--require-explicit-app-id",
            "--json",
        ])
        .expect("parse validate-signing");
        assert!(matches!(
            vs.command,
            Some(Command::ValidateSigning(ref a)) if a.require_explicit_app_id && a.json
        ));

        let sc = Cli::try_parse_from([
            "fastlane-rs",
            "validate-screenshots",
            "--platform",
            "android",
            "fastlane/metadata/android",
            "--required-locales",
            "en-US,fr-FR",
            "--require-feature-graphic",
            "--require-icon",
            "--json",
        ])
        .expect("parse validate-screenshots");
        assert!(matches!(
            sc.command,
            Some(Command::ValidateScreenshots(ref a))
                if a.require_feature_graphic && a.require_icon && a.json
        ));

        let te = Cli::try_parse_from([
            "fastlane-rs",
            "train",
            "evaluate",
            "--state",
            "train.json",
            "--telemetry",
            "telemetry.json",
            "--signing-key",
            "audit-secret",
            "--out",
            "train-next.json",
            "--json",
        ])
        .expect("parse train evaluate");
        assert!(matches!(
            te.command,
            Some(Command::Train {
                action: TrainSubcommand::Evaluate { json: true, .. }
            })
        ));

        let ti = Cli::try_parse_from([
            "fastlane-rs",
            "train",
            "init",
            "--train-id",
            "ios-2.4.0",
            "--platform",
            "ios",
            "--version",
            "2.4.0",
            "--build",
            "240",
            "--stages",
            "1,5,20,50,100",
            "--start",
        ])
        .expect("parse train init");
        assert!(matches!(
            ti.command,
            Some(Command::Train {
                action: TrainSubcommand::Init { start: true, .. }
            })
        ));

        let tv = Cli::try_parse_from([
            "fastlane-rs",
            "train",
            "verify-audit",
            "train.json",
            "--signing-key",
            "audit-secret",
            "--json",
        ])
        .expect("parse train verify-audit");
        assert!(matches!(
            tv.command,
            Some(Command::Train {
                action: TrainSubcommand::VerifyAudit { json: true, .. }
            })
        ));
    }

    #[test]
    fn cli_parses_pass12_subcommands() {
        let ipa = Cli::try_parse_from([
            "fastlane-rs",
            "inspect-ipa",
            "build/MyApp.ipa",
            "--max-mb",
            "256",
            "--json",
        ])
        .expect("parse inspect-ipa");
        assert!(matches!(
            ipa.command,
            Some(Command::InspectIpa {
                max_mb: 256,
                json: true,
                ..
            })
        ));

        let apk = Cli::try_parse_from([
            "fastlane-rs",
            "inspect-apk",
            "build/app-release.apk",
            "--min-target-sdk",
            "35",
            "--json",
        ])
        .expect("parse inspect-apk");
        assert!(matches!(
            apk.command,
            Some(Command::InspectApk {
                min_target_sdk: 35,
                json: true,
                ..
            })
        ));

        let diff = Cli::try_parse_from([
            "fastlane-rs",
            "diff-builds",
            "v1.apk",
            "v2.apk",
            "--max-size-delta-mb",
            "2.5",
            "--fail-on-min-os-bump",
            "--json",
        ])
        .expect("parse diff-builds");
        assert!(matches!(
            diff.command,
            Some(Command::DiffBuilds(ref a))
                if a.max_size_delta_mb == Some(2.5) && a.fail_on_min_os_bump && a.json
        ));

        let rt = Cli::try_parse_from([
            "fastlane-rs",
            "retrace",
            "--mapping",
            "mapping.txt",
            "--trace",
            "crash.txt",
            "--output",
            "retraced.txt",
            "--json",
        ])
        .expect("parse retrace");
        assert!(matches!(
            rt.command,
            Some(Command::Retrace(ref a)) if a.json && a.trace.is_some() && a.output.is_some()
        ));

        let au = Cli::try_parse_from([
            "fastlane-rs",
            "audit",
            "--format",
            "sarif",
            "--profile",
            "AppStore.mobileprovision",
            "--privacy-manifest",
            "PrivacyInfo.xcprivacy",
            "--storekit",
            "App.storekit",
            "--ipa",
            "build/App.ipa",
            "--apk",
            "build/app.apk",
            "--old-build",
            "v1.apk",
            "--new-build",
            "v2.apk",
            "--max-size-delta-mb",
            "3.0",
            "--output",
            "report.sarif",
        ])
        .expect("parse audit");
        assert!(matches!(
            au.command,
            Some(Command::Audit(ref a))
                if a.format == "sarif"
                    && a.ipa.is_some()
                    && a.apk.is_some()
                    && a.max_size_delta_mb == Some(3.0)
        ));
    }

    #[test]
    fn cli_parses_pass13_subcommands() {
        let l10n = Cli::try_parse_from([
            "fastlane-rs",
            "validate-l10n",
            "--path",
            "ios/Resources",
            "--source-locale",
            "en",
            "--required-locales",
            "fr,de,ja",
            "--max-len",
            "app_title=30",
            "--format",
            "sarif",
            "--output",
            "l10n.sarif",
        ])
        .expect("parse validate-l10n");
        assert!(matches!(
            l10n.command,
            Some(Command::ValidateL10n(ref a))
                if a.format == "sarif"
                    && a.source_locale.as_deref() == Some("en")
                    && a.max_lens == vec!["app_title=30".to_string()]
        ));

        let xliff = Cli::try_parse_from([
            "fastlane-rs",
            "export-xliff",
            "--file",
            "Localizable.xcstrings",
            "--target-locale",
            "fr",
            "--untranslated-only",
            "--output",
            "fr.xliff",
        ])
        .expect("parse export-xliff");
        assert!(matches!(
            xliff.command,
            Some(Command::ExportXliff(ref a))
                if a.target_locale == "fr" && a.untranslated_only && a.output.is_some()
        ));

        let dl = Cli::try_parse_from([
            "fastlane-rs",
            "validate-deeplinks",
            "--aasa",
            ".well-known/apple-app-site-association",
            "--assetlinks",
            ".well-known/assetlinks.json",
            "--profile",
            "AppStore.mobileprovision",
            "--android-manifest",
            "app/src/main/AndroidManifest.xml",
            "--domain",
            "shop.example.test",
            "--test-url",
            "https://shop.example.test/products/42",
            "--test-url",
            "https://shop.example.test/account/logout",
            "--format",
            "sarif",
        ])
        .expect("parse validate-deeplinks");
        assert!(matches!(
            dl.command,
            Some(Command::ValidateDeeplinks(ref a))
                if a.aasa.is_some()
                    && a.assetlinks.is_some()
                    && a.test_urls.len() == 2
                    && a.format == "sarif"
        ));
    }
}

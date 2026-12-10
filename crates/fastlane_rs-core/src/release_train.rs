//! Deterministic Staged Release-Train & Rollout Gate Engine with Signed JSON Audit Trail.
//!
//! Pure-Rust (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`):
//! - Multi-stage rollout state machine (`Pending -> 1% -> 5% -> 20% -> 50% -> 100% (COMPLETED)`
//!   or `HALTED` / `ROLLED_BACK`) driven by deterministic telemetry gates:
//!   - Crash-free sessions percentage (`>= 99.5%` promote/hold, `< 99.5%` halt, `< 98.5%` rollback)
//!   - ANR rate percentage (`<= 0.47%` Google Play threshold, `> 0.47%` halt, `> 1.0%` rollback)
//!   - Cold-start p95 regression budget (absolute ms & percentage vs baseline)
//!   - Minimum soak hours (`>= 24h`) and minimum active users (`>= 1000`) -> `HOLD` when healthy
//! - Fail-closed handling of `NaN`, `Infinity`, negative, out-of-range, or missing required metrics.
//! - Tamper-evident hash-chained JSON audit trail cryptographically signed with either
//!   **HMAC-SHA256** or **ES256 (ECDSA P-256 `.p8`)**, with full offline chain + signature verifier.

use crate::crypto::{
    base64url_decode, base64url_encode, es256_sign_p8_pem, es256_verify_pem, hex_decode,
    hex_encode, hmac_sha256, sha256,
};
use crate::error::FastlaneError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_ROLLOUT_STAGES_PCT: &[f64] = &[1.0, 5.0, 20.0, 50.0, 100.0];
pub const DEFAULT_MIN_CRASH_FREE_SESSIONS_PCT: f64 = 99.5;
pub const DEFAULT_ROLLBACK_CRASH_FREE_SESSIONS_PCT: f64 = 98.5;
pub const DEFAULT_MAX_ANR_RATE_PCT: f64 = 0.47;
pub const DEFAULT_ROLLBACK_ANR_RATE_PCT: f64 = 1.0;
pub const DEFAULT_MAX_COLD_START_P95_REGRESSION_MS: f64 = 150.0;
pub const DEFAULT_ROLLBACK_COLD_START_P95_REGRESSION_MS: f64 = 500.0;
pub const DEFAULT_MAX_COLD_START_P95_REGRESSION_PCT: f64 = 10.0;
pub const DEFAULT_MIN_SOAK_HOURS: f64 = 24.0;
pub const DEFAULT_MIN_ACTIVE_USERS: u64 = 1_000;
pub const GENESIS_AUDIT_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Lifecycle state of a staged release train.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrainState {
    Pending,
    RollingOut,
    Completed,
    Halted,
    RolledBack,
}

impl TrainState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::RollingOut => "ROLLING_OUT",
            Self::Completed => "COMPLETED",
            Self::Halted => "HALTED",
            Self::RolledBack => "ROLLED_BACK",
        }
    }
}

/// Deterministic decision produced by evaluating telemetry at a release-train stage.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrainDecision {
    Promote,
    Hold,
    Halt,
    Rollback,
    Resume,
    NoOp,
}

impl TrainDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Promote => "PROMOTE",
            Self::Hold => "HOLD",
            Self::Halt => "HALT",
            Self::Rollback => "ROLLBACK",
            Self::Resume => "RESUME",
            Self::NoOp => "NO_OP",
        }
    }
}

/// Individual telemetry gate outcome (ordered by severity: Pass < Hold < Halt < Rollback).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateOutcome {
    Pass,
    Hold,
    Halt,
    Rollback,
}

/// Gate evaluation policy for a staged release train.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReleaseTrainPolicy {
    /// Strictly ascending rollout stage percentages ending in `100.0` (default `[1, 5, 20, 50, 100]`).
    #[serde(default = "default_stages_pct")]
    pub stages_pct: Vec<f64>,
    /// Minimum crash-free sessions percentage required to avoid halting (default `99.5`).
    #[serde(default = "default_min_crash_free")]
    pub min_crash_free_sessions_pct: f64,
    /// Critical crash-free sessions percentage below which the train immediately rolls back (default `Some(98.5)`).
    #[serde(default = "default_rollback_crash_free")]
    pub rollback_crash_free_sessions_pct: Option<f64>,
    /// Maximum allowed ANR rate percentage (Google Play bad-behavior threshold `0.47`).
    #[serde(default = "default_max_anr")]
    pub max_anr_rate_pct: f64,
    /// Critical ANR rate percentage above which the train immediately rolls back (default `Some(1.0)`).
    #[serde(default = "default_rollback_anr")]
    pub rollback_anr_rate_pct: Option<f64>,
    /// Whether `anr_rate_pct` must be present in telemetry (fail-closed if missing; default `true`).
    #[serde(default = "default_true")]
    pub require_anr_metric: bool,
    /// Maximum allowed cold-start p95 latency regression in milliseconds over baseline (default `Some(150.0)`).
    #[serde(default = "default_max_cold_start_ms")]
    pub max_cold_start_p95_regression_ms: Option<f64>,
    /// Critical cold-start p95 regression in ms triggering immediate rollback (default `Some(500.0)`).
    #[serde(default = "default_rollback_cold_start_ms")]
    pub rollback_cold_start_p95_regression_ms: Option<f64>,
    /// Maximum allowed cold-start p95 latency regression percentage over baseline (default `Some(10.0)`).
    #[serde(default = "default_max_cold_start_pct")]
    pub max_cold_start_p95_regression_pct: Option<f64>,
    /// Whether cold-start p95 + baseline must be present in telemetry (default `false`).
    #[serde(default)]
    pub require_cold_start_metric: bool,
    /// Minimum soak duration in hours at a stage before promotion (default `24.0`).
    #[serde(default = "default_min_soak_hours")]
    pub min_soak_hours: f64,
    /// Minimum active users exposed at a stage before promotion (default `1000`).
    #[serde(default = "default_min_active_users")]
    pub min_active_users: u64,
    /// Optional per-stage soak-hour overrides keyed by 0-based stage index.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stage_min_soak_hours: BTreeMap<usize, f64>,
    /// Optional per-stage active-user overrides keyed by 0-based stage index.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stage_min_active_users: BTreeMap<usize, u64>,
}

fn default_stages_pct() -> Vec<f64> {
    DEFAULT_ROLLOUT_STAGES_PCT.to_vec()
}
fn default_min_crash_free() -> f64 {
    DEFAULT_MIN_CRASH_FREE_SESSIONS_PCT
}
fn default_rollback_crash_free() -> Option<f64> {
    Some(DEFAULT_ROLLBACK_CRASH_FREE_SESSIONS_PCT)
}
fn default_max_anr() -> f64 {
    DEFAULT_MAX_ANR_RATE_PCT
}
fn default_rollback_anr() -> Option<f64> {
    Some(DEFAULT_ROLLBACK_ANR_RATE_PCT)
}
fn default_true() -> bool {
    true
}
fn default_max_cold_start_ms() -> Option<f64> {
    Some(DEFAULT_MAX_COLD_START_P95_REGRESSION_MS)
}
fn default_rollback_cold_start_ms() -> Option<f64> {
    Some(DEFAULT_ROLLBACK_COLD_START_P95_REGRESSION_MS)
}
fn default_max_cold_start_pct() -> Option<f64> {
    Some(DEFAULT_MAX_COLD_START_P95_REGRESSION_PCT)
}
fn default_min_soak_hours() -> f64 {
    DEFAULT_MIN_SOAK_HOURS
}
fn default_min_active_users() -> u64 {
    DEFAULT_MIN_ACTIVE_USERS
}

impl Default for ReleaseTrainPolicy {
    fn default() -> Self {
        Self {
            stages_pct: default_stages_pct(),
            min_crash_free_sessions_pct: default_min_crash_free(),
            rollback_crash_free_sessions_pct: default_rollback_crash_free(),
            max_anr_rate_pct: default_max_anr(),
            rollback_anr_rate_pct: default_rollback_anr(),
            require_anr_metric: true,
            max_cold_start_p95_regression_ms: default_max_cold_start_ms(),
            rollback_cold_start_p95_regression_ms: default_rollback_cold_start_ms(),
            max_cold_start_p95_regression_pct: default_max_cold_start_pct(),
            require_cold_start_metric: false,
            min_soak_hours: default_min_soak_hours(),
            min_active_users: default_min_active_users(),
            stage_min_soak_hours: BTreeMap::new(),
            stage_min_active_users: BTreeMap::new(),
        }
    }
}

/// Telemetry observation snapshot evaluated by the release-train gate engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StageTelemetry {
    pub crash_free_sessions_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anr_rate_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_start_p95_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_cold_start_p95_ms: Option<f64>,
    pub soak_hours: f64,
    pub active_users: u64,
    pub observed_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Individual gate check record stored inside the signed audit trail.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrainGateCheck {
    pub gate: String,
    pub outcome: GateOutcome,
    pub actual: String,
    pub threshold: String,
    pub message: String,
}

/// Deterministic payload hashed and cryptographically signed for every release-train transition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditPayload {
    pub seq: u64,
    pub train_id: String,
    pub platform: String,
    pub release_version: String,
    pub build_number: String,
    pub timestamp_unix: i64,
    pub from_state: TrainState,
    pub to_state: TrainState,
    pub from_rollout_pct: f64,
    pub to_rollout_pct: f64,
    pub decision: TrainDecision,
    pub gate_checks: Vec<TrainGateCheck>,
    pub reasons: Vec<String>,
    pub prev_entry_sha256: String,
}

/// Hash-chained and cryptographically signed audit-trail entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedAuditEntry {
    pub payload: AuditPayload,
    pub entry_sha256: String,
    pub signature_alg: String,
    pub signature: String,
}

/// Cryptographic key used to sign release-train audit entries.
#[derive(Debug, Clone)]
pub enum AuditSigningKey {
    HmacSha256(String),
    Es256PrivateKeyPem(String),
}

/// Cryptographic key used to verify signed release-train audit trails.
#[derive(Debug, Clone)]
pub enum AuditVerificationKey {
    HmacSha256(String),
    Es256PublicKeyPem(String),
}

/// Verification report returned by `verify_audit_trail`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditTrailVerificationReport {
    pub valid: bool,
    pub entries_verified: usize,
    pub head_sha256: String,
    pub errors: Vec<String>,
}

/// Complete persistent state of a staged release train.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReleaseTrain {
    pub train_id: String,
    pub platform: String,
    pub release_version: String,
    pub build_number: String,
    pub state: TrainState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_stage_index: Option<usize>,
    pub current_rollout_pct: f64,
    pub policy: ReleaseTrainPolicy,
    pub audit_trail: Vec<SignedAuditEntry>,
}

/// Result of a single release-train evaluation step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrainEvaluationResult {
    pub decision: TrainDecision,
    pub from_state: TrainState,
    pub to_state: TrainState,
    pub from_rollout_pct: f64,
    pub to_rollout_pct: f64,
    pub gate_checks: Vec<TrainGateCheck>,
    pub reasons: Vec<String>,
    pub audit_entry: SignedAuditEntry,
}

// ---------------------------------------------------------------------------
// Policy Validation & Train Construction
// ---------------------------------------------------------------------------

fn is_valid_pct(v: f64) -> bool {
    v.is_finite() && (0.0..=100.0).contains(&v)
}

/// Validate that a `ReleaseTrainPolicy` is mathematically sound and strictly monotonic.
pub fn validate_train_policy(policy: &ReleaseTrainPolicy) -> Result<(), FastlaneError> {
    if policy.stages_pct.is_empty() {
        return Err(FastlaneError::ReleaseTrainError {
            message: "stages_pct must contain at least one rollout stage".to_string(),
        });
    }
    let mut prev = 0.0f64;
    for (idx, &stage) in policy.stages_pct.iter().enumerate() {
        if !stage.is_finite() || stage <= 0.0 || stage > 100.0 {
            return Err(FastlaneError::ReleaseTrainError {
                message: format!("stages_pct[{idx}]={stage} must be finite and within (0, 100]"),
            });
        }
        if stage <= prev {
            return Err(FastlaneError::ReleaseTrainError {
                message: format!(
                    "stages_pct must be strictly ascending (stage[{idx}]={stage} <= previous {prev})"
                ),
            });
        }
        prev = stage;
    }
    if (prev - 100.0).abs() > 1e-6 {
        return Err(FastlaneError::ReleaseTrainError {
            message: format!("final rollout stage must be 100.0%, got {prev}%"),
        });
    }

    if !is_valid_pct(policy.min_crash_free_sessions_pct) {
        return Err(FastlaneError::ReleaseTrainError {
            message: format!(
                "invalid min_crash_free_sessions_pct: {}",
                policy.min_crash_free_sessions_pct
            ),
        });
    }
    if let Some(rb) = policy.rollback_crash_free_sessions_pct {
        if !is_valid_pct(rb) || rb > policy.min_crash_free_sessions_pct {
            return Err(FastlaneError::ReleaseTrainError {
                message: format!(
                    "rollback_crash_free_sessions_pct ({rb}) must be in [0, min_crash_free_sessions_pct={}]",
                    policy.min_crash_free_sessions_pct
                ),
            });
        }
    }

    if !is_valid_pct(policy.max_anr_rate_pct) {
        return Err(FastlaneError::ReleaseTrainError {
            message: format!("invalid max_anr_rate_pct: {}", policy.max_anr_rate_pct),
        });
    }
    if let Some(rb) = policy.rollback_anr_rate_pct {
        if !is_valid_pct(rb) || rb < policy.max_anr_rate_pct {
            return Err(FastlaneError::ReleaseTrainError {
                message: format!(
                    "rollback_anr_rate_pct ({rb}) must be >= max_anr_rate_pct ({}) and <= 100",
                    policy.max_anr_rate_pct
                ),
            });
        }
    }

    if !policy.min_soak_hours.is_finite() || policy.min_soak_hours < 0.0 {
        return Err(FastlaneError::ReleaseTrainError {
            message: format!("invalid min_soak_hours: {}", policy.min_soak_hours),
        });
    }
    if let Some(ms) = policy.max_cold_start_p95_regression_ms {
        if !ms.is_finite() || ms < 0.0 {
            return Err(FastlaneError::ReleaseTrainError {
                message: format!("invalid max_cold_start_p95_regression_ms: {ms}"),
            });
        }
    }
    if let Some(rb_ms) = policy.rollback_cold_start_p95_regression_ms {
        if !rb_ms.is_finite() || rb_ms < 0.0 {
            return Err(FastlaneError::ReleaseTrainError {
                message: format!("invalid rollback_cold_start_p95_regression_ms: {rb_ms}"),
            });
        }
        if let Some(max_ms) = policy.max_cold_start_p95_regression_ms {
            if rb_ms < max_ms {
                return Err(FastlaneError::ReleaseTrainError {
                    message: format!(
                        "rollback_cold_start_p95_regression_ms ({rb_ms}) must be >= max_cold_start_p95_regression_ms ({max_ms})"
                    ),
                });
            }
        }
    }
    if let Some(pct) = policy.max_cold_start_p95_regression_pct {
        if !pct.is_finite() || pct < 0.0 {
            return Err(FastlaneError::ReleaseTrainError {
                message: format!("invalid max_cold_start_p95_regression_pct: {pct}"),
            });
        }
    }

    for (&stage_idx, &hrs) in &policy.stage_min_soak_hours {
        if !hrs.is_finite() || hrs < 0.0 {
            return Err(FastlaneError::ReleaseTrainError {
                message: format!("invalid stage_min_soak_hours[{stage_idx}]: {hrs}"),
            });
        }
    }

    Ok(())
}

impl ReleaseTrain {
    /// Create a new release train in `PENDING` state (`0%`) after validating its policy.
    pub fn new(
        train_id: impl Into<String>,
        platform: impl Into<String>,
        release_version: impl Into<String>,
        build_number: impl Into<String>,
        policy: ReleaseTrainPolicy,
    ) -> Result<Self, FastlaneError> {
        validate_train_policy(&policy)?;
        let id = train_id.into();
        if id.trim().is_empty() {
            return Err(FastlaneError::ReleaseTrainError {
                message: "train_id must not be empty".to_string(),
            });
        }
        Ok(Self {
            train_id: id,
            platform: platform.into(),
            release_version: release_version.into(),
            build_number: build_number.into(),
            state: TrainState::Pending,
            current_stage_index: None,
            current_rollout_pct: 0.0,
            policy,
            audit_trail: Vec::new(),
        })
    }

    /// Create a new release train already started at stage `0` (e.g. `1%`, `ROLLING_OUT`).
    pub fn start_at_first_stage(
        train_id: impl Into<String>,
        platform: impl Into<String>,
        release_version: impl Into<String>,
        build_number: impl Into<String>,
        policy: ReleaseTrainPolicy,
    ) -> Result<Self, FastlaneError> {
        let mut train = Self::new(train_id, platform, release_version, build_number, policy)?;
        let first_pct = train.policy.stages_pct.first().copied().unwrap_or(100.0);
        train.current_stage_index = Some(0);
        train.current_rollout_pct = first_pct;
        train.state = if train.policy.stages_pct.len() == 1 {
            TrainState::Completed
        } else {
            TrainState::RollingOut
        };
        Ok(train)
    }

    /// Return the latest entry SHA-256 hash in the audit chain, or `GENESIS_AUDIT_SHA256` if empty.
    pub fn head_audit_sha256(&self) -> String {
        self.audit_trail
            .last()
            .map(|e| e.entry_sha256.clone())
            .unwrap_or_else(|| GENESIS_AUDIT_SHA256.to_string())
    }
}

// ---------------------------------------------------------------------------
// Signing & Constant-Time Verification Helpers
// ---------------------------------------------------------------------------

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sign_audit_payload(
    payload: AuditPayload,
    key: &AuditSigningKey,
) -> Result<SignedAuditEntry, FastlaneError> {
    let canonical = serde_json::to_string(&payload)?;
    let digest = sha256(canonical.as_bytes());
    let entry_sha256 = hex_encode(&digest);

    let (signature_alg, signature) = match key {
        AuditSigningKey::HmacSha256(secret) => {
            if secret.is_empty() {
                return Err(FastlaneError::ReleaseTrainError {
                    message: "HMAC-SHA256 audit signing key must not be empty".to_string(),
                });
            }
            let mac = hmac_sha256(secret.as_bytes(), canonical.as_bytes());
            ("HMAC-SHA256".to_string(), hex_encode(&mac))
        }
        AuditSigningKey::Es256PrivateKeyPem(pem) => {
            let sig = es256_sign_p8_pem(pem, canonical.as_bytes())?;
            ("ES256".to_string(), base64url_encode(&sig))
        }
    };

    Ok(SignedAuditEntry {
        payload,
        entry_sha256,
        signature_alg,
        signature,
    })
}

/// Verify hash-chain continuity, canonical SHA-256 payload digests, and cryptographic signatures
/// across an entire release-train audit trail.
pub fn verify_audit_trail(
    entries: &[SignedAuditEntry],
    key: &AuditVerificationKey,
) -> AuditTrailVerificationReport {
    let mut errors = Vec::new();
    let mut expected_prev = GENESIS_AUDIT_SHA256.to_string();
    let mut verified_count = 0usize;

    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        let mut entry_ok = true;

        if entry.payload.seq != expected_seq {
            entry_ok = false;
            errors.push(format!(
                "entry[{idx}]: sequence mismatch (got {}, expected {expected_seq})",
                entry.payload.seq
            ));
        }

        if entry.payload.prev_entry_sha256 != expected_prev {
            entry_ok = false;
            errors.push(format!(
                "entry[{idx}]: hash-chain break (prev_entry_sha256='{}', expected '{expected_prev}')",
                entry.payload.prev_entry_sha256
            ));
        }

        match serde_json::to_string(&entry.payload) {
            Ok(canonical) => {
                let recomputed = hex_encode(&sha256(canonical.as_bytes()));
                if !ct_eq_bytes(recomputed.as_bytes(), entry.entry_sha256.as_bytes()) {
                    entry_ok = false;
                    errors.push(format!(
                        "entry[{idx}]: payload SHA-256 tamper detected (computed '{recomputed}', recorded '{}')",
                        entry.entry_sha256
                    ));
                }

                match key {
                    AuditVerificationKey::HmacSha256(secret) => {
                        if entry.signature_alg != "HMAC-SHA256" {
                            entry_ok = false;
                            errors.push(format!(
                                "entry[{idx}]: unexpected signature_alg '{}' for HMAC-SHA256 verifier",
                                entry.signature_alg
                            ));
                        } else {
                            let expected_mac = hmac_sha256(secret.as_bytes(), canonical.as_bytes());
                            match hex_decode(&entry.signature) {
                                Ok(sig_bytes) if ct_eq_bytes(&expected_mac, &sig_bytes) => {}
                                _ => {
                                    entry_ok = false;
                                    errors.push(format!(
                                        "entry[{idx}]: HMAC-SHA256 signature verification failed"
                                    ));
                                }
                            }
                        }
                    }
                    AuditVerificationKey::Es256PublicKeyPem(pub_pem) => {
                        if entry.signature_alg != "ES256" {
                            entry_ok = false;
                            errors.push(format!(
                                "entry[{idx}]: unexpected signature_alg '{}' for ES256 verifier",
                                entry.signature_alg
                            ));
                        } else {
                            match base64url_decode(&entry.signature) {
                                Ok(sig_bytes) => {
                                    if let Err(e) =
                                        es256_verify_pem(pub_pem, canonical.as_bytes(), &sig_bytes)
                                    {
                                        entry_ok = false;
                                        errors.push(format!(
                                            "entry[{idx}]: ES256 signature verification failed: {e}"
                                        ));
                                    }
                                }
                                Err(e) => {
                                    entry_ok = false;
                                    errors.push(format!(
                                        "entry[{idx}]: invalid base64url ES256 signature: {e}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                entry_ok = false;
                errors.push(format!("entry[{idx}]: failed serializing payload: {e}"));
            }
        }

        expected_prev = entry.entry_sha256.clone();
        if entry_ok {
            verified_count += 1;
        }
    }

    AuditTrailVerificationReport {
        valid: errors.is_empty(),
        entries_verified: verified_count,
        head_sha256: expected_prev,
        errors,
    }
}

// ---------------------------------------------------------------------------
// Telemetry Gate Evaluation & State Machine Transitions
// ---------------------------------------------------------------------------

fn evaluate_telemetry_gates(
    policy: &ReleaseTrainPolicy,
    stage_index: Option<usize>,
    telemetry: &StageTelemetry,
    check_soak_and_users: bool,
) -> (GateOutcome, Vec<TrainGateCheck>, Vec<String>) {
    let mut checks = Vec::new();
    let mut reasons = Vec::new();
    let mut worst = GateOutcome::Pass;

    let mut record = |check: TrainGateCheck| {
        if check.outcome > worst {
            worst = check.outcome;
        }
        if check.outcome != GateOutcome::Pass {
            reasons.push(check.message.clone());
        }
        checks.push(check);
    };

    // 1. Crash-free sessions gate
    let cfs = telemetry.crash_free_sessions_pct;
    if !is_valid_pct(cfs) {
        record(TrainGateCheck {
            gate: "crash_free_sessions".to_string(),
            outcome: GateOutcome::Halt,
            actual: format!("{cfs}"),
            threshold: format!(">= {:.2}%", policy.min_crash_free_sessions_pct),
            message: format!("HALT: invalid crash_free_sessions_pct value '{cfs}' (fail-closed)"),
        });
    } else if policy
        .rollback_crash_free_sessions_pct
        .is_some_and(|rb| cfs < rb)
    {
        let rb = policy.rollback_crash_free_sessions_pct.unwrap_or(0.0);
        record(TrainGateCheck {
            gate: "crash_free_sessions".to_string(),
            outcome: GateOutcome::Rollback,
            actual: format!("{cfs:.2}%"),
            threshold: format!("rollback < {rb:.2}%"),
            message: format!(
                "ROLLBACK: crash-free sessions {cfs:.2}% fell below critical rollback floor {rb:.2}%"
            ),
        });
    } else if cfs < policy.min_crash_free_sessions_pct {
        record(TrainGateCheck {
            gate: "crash_free_sessions".to_string(),
            outcome: GateOutcome::Halt,
            actual: format!("{cfs:.2}%"),
            threshold: format!(">= {:.2}%", policy.min_crash_free_sessions_pct),
            message: format!(
                "HALT: crash-free sessions {cfs:.2}% is below required {:.2}%",
                policy.min_crash_free_sessions_pct
            ),
        });
    } else {
        record(TrainGateCheck {
            gate: "crash_free_sessions".to_string(),
            outcome: GateOutcome::Pass,
            actual: format!("{cfs:.2}%"),
            threshold: format!(">= {:.2}%", policy.min_crash_free_sessions_pct),
            message: format!(
                "crash-free sessions {cfs:.2}% meets threshold >= {:.2}%",
                policy.min_crash_free_sessions_pct
            ),
        });
    }

    // 2. ANR rate gate
    match telemetry.anr_rate_pct {
        Some(anr) => {
            if !is_valid_pct(anr) {
                record(TrainGateCheck {
                    gate: "anr_rate".to_string(),
                    outcome: GateOutcome::Halt,
                    actual: format!("{anr}"),
                    threshold: format!("<= {:.2}%", policy.max_anr_rate_pct),
                    message: format!("HALT: invalid anr_rate_pct value '{anr}' (fail-closed)"),
                });
            } else if policy.rollback_anr_rate_pct.is_some_and(|rb| anr > rb) {
                let rb = policy.rollback_anr_rate_pct.unwrap_or(100.0);
                record(TrainGateCheck {
                    gate: "anr_rate".to_string(),
                    outcome: GateOutcome::Rollback,
                    actual: format!("{anr:.2}%"),
                    threshold: format!("rollback > {rb:.2}%"),
                    message: format!(
                        "ROLLBACK: ANR rate {anr:.2}% exceeded critical rollback ceiling {rb:.2}%"
                    ),
                });
            } else if anr > policy.max_anr_rate_pct {
                record(TrainGateCheck {
                    gate: "anr_rate".to_string(),
                    outcome: GateOutcome::Halt,
                    actual: format!("{anr:.2}%"),
                    threshold: format!("<= {:.2}%", policy.max_anr_rate_pct),
                    message: format!(
                        "HALT: ANR rate {anr:.2}% exceeds maximum allowed {:.2}%",
                        policy.max_anr_rate_pct
                    ),
                });
            } else {
                record(TrainGateCheck {
                    gate: "anr_rate".to_string(),
                    outcome: GateOutcome::Pass,
                    actual: format!("{anr:.2}%"),
                    threshold: format!("<= {:.2}%", policy.max_anr_rate_pct),
                    message: format!(
                        "ANR rate {anr:.2}% is within threshold <= {:.2}%",
                        policy.max_anr_rate_pct
                    ),
                });
            }
        }
        None if policy.require_anr_metric => {
            record(TrainGateCheck {
                gate: "anr_rate".to_string(),
                outcome: GateOutcome::Halt,
                actual: "missing".to_string(),
                threshold: format!("<= {:.2}%", policy.max_anr_rate_pct),
                message: "HALT: required ANR rate metric is missing (fail-closed)".to_string(),
            });
        }
        None => {}
    }

    // 3. Cold-start p95 latency regression budget
    match (
        telemetry.cold_start_p95_ms,
        telemetry.baseline_cold_start_p95_ms,
    ) {
        (Some(curr), Some(base)) => {
            if !curr.is_finite() || !base.is_finite() || curr < 0.0 || base <= 0.0 {
                record(TrainGateCheck {
                    gate: "cold_start_p95_regression".to_string(),
                    outcome: GateOutcome::Halt,
                    actual: format!("curr={curr}, base={base}"),
                    threshold: "valid positive finite ms".to_string(),
                    message: format!(
                        "HALT: invalid cold-start p95 telemetry (curr={curr}, baseline={base})"
                    ),
                });
            } else {
                let delta_ms = curr - base;
                let delta_pct = (delta_ms / base) * 100.0;
                let max_ms_opt = policy.max_cold_start_p95_regression_ms;
                let max_pct_opt = policy.max_cold_start_p95_regression_pct;
                let rb_ms_opt = policy.rollback_cold_start_p95_regression_ms;

                let threshold_desc = match (max_ms_opt, max_pct_opt) {
                    (Some(ms), Some(pct)) => format!("<= +{ms:.0}ms and <= +{pct:.1}%"),
                    (Some(ms), None) => format!("<= +{ms:.0}ms"),
                    (None, Some(pct)) => format!("<= +{pct:.1}%"),
                    (None, None) => "unbounded".to_string(),
                };

                if rb_ms_opt.is_some_and(|rb| delta_ms > rb) {
                    let rb = rb_ms_opt.unwrap_or(0.0);
                    record(TrainGateCheck {
                        gate: "cold_start_p95_regression".to_string(),
                        outcome: GateOutcome::Rollback,
                        actual: format!("{curr:.1}ms ({delta_ms:+.1}ms / {delta_pct:+.1}%)"),
                        threshold: format!("rollback > +{rb:.0}ms"),
                        message: format!(
                            "ROLLBACK: cold-start p95 regressed by {delta_ms:+.1}ms (exceeds critical +{rb:.0}ms)"
                        ),
                    });
                } else if max_ms_opt.is_some_and(|m| delta_ms > m)
                    || max_pct_opt.is_some_and(|p| delta_pct > p)
                {
                    record(TrainGateCheck {
                        gate: "cold_start_p95_regression".to_string(),
                        outcome: GateOutcome::Halt,
                        actual: format!("{curr:.1}ms ({delta_ms:+.1}ms / {delta_pct:+.1}%)"),
                        threshold: threshold_desc.clone(),
                        message: format!(
                            "HALT: cold-start p95 regressed by {delta_ms:+.1}ms ({delta_pct:+.1}%) vs baseline {base:.1}ms (budget: {threshold_desc})"
                        ),
                    });
                } else {
                    record(TrainGateCheck {
                        gate: "cold_start_p95_regression".to_string(),
                        outcome: GateOutcome::Pass,
                        actual: format!("{curr:.1}ms ({delta_ms:+.1}ms / {delta_pct:+.1}%)"),
                        threshold: threshold_desc,
                        message: format!(
                            "cold-start p95 {curr:.1}ms ({delta_ms:+.1}ms / {delta_pct:+.1}%) is within regression budget"
                        ),
                    });
                }
            }
        }
        _ if policy.require_cold_start_metric => {
            record(TrainGateCheck {
                gate: "cold_start_p95_regression".to_string(),
                outcome: GateOutcome::Halt,
                actual: "missing".to_string(),
                threshold: "cold_start_p95_ms + baseline required".to_string(),
                message:
                    "HALT: required cold-start p95 metric or baseline is missing (fail-closed)"
                        .to_string(),
            });
        }
        _ => {}
    }

    // 4. Soak hours & active users readiness gates (only block promotion with HOLD, never trigger HALT unless invalid)
    if check_soak_and_users {
        let req_soak = stage_index
            .and_then(|i| policy.stage_min_soak_hours.get(&i).copied())
            .unwrap_or(policy.min_soak_hours);
        if !telemetry.soak_hours.is_finite() || telemetry.soak_hours < 0.0 {
            record(TrainGateCheck {
                gate: "min_soak_hours".to_string(),
                outcome: GateOutcome::Halt,
                actual: format!("{}", telemetry.soak_hours),
                threshold: format!(">= {req_soak:.1}h"),
                message: format!(
                    "HALT: invalid soak_hours value '{}' (fail-closed)",
                    telemetry.soak_hours
                ),
            });
        } else if telemetry.soak_hours < req_soak {
            record(TrainGateCheck {
                gate: "min_soak_hours".to_string(),
                outcome: GateOutcome::Hold,
                actual: format!("{:.1}h", telemetry.soak_hours),
                threshold: format!(">= {req_soak:.1}h"),
                message: format!(
                    "HOLD: soak duration {:.1}h has not reached required {req_soak:.1}h",
                    telemetry.soak_hours
                ),
            });
        } else {
            record(TrainGateCheck {
                gate: "min_soak_hours".to_string(),
                outcome: GateOutcome::Pass,
                actual: format!("{:.1}h", telemetry.soak_hours),
                threshold: format!(">= {req_soak:.1}h"),
                message: format!(
                    "soak duration {:.1}h meets required {req_soak:.1}h",
                    telemetry.soak_hours
                ),
            });
        }

        let req_users = stage_index
            .and_then(|i| policy.stage_min_active_users.get(&i).copied())
            .unwrap_or(policy.min_active_users);
        if telemetry.active_users < req_users {
            record(TrainGateCheck {
                gate: "min_active_users".to_string(),
                outcome: GateOutcome::Hold,
                actual: telemetry.active_users.to_string(),
                threshold: format!(">= {req_users}"),
                message: format!(
                    "HOLD: active users {} is below minimum sample size {req_users}",
                    telemetry.active_users
                ),
            });
        } else {
            record(TrainGateCheck {
                gate: "min_active_users".to_string(),
                outcome: GateOutcome::Pass,
                actual: telemetry.active_users.to_string(),
                threshold: format!(">= {req_users}"),
                message: format!(
                    "active users {} meets minimum sample size {req_users}",
                    telemetry.active_users
                ),
            });
        }
    }

    (worst, checks, reasons)
}

/// Evaluate one telemetry observation against `train`, advance/hold/halt/rollback the state machine
/// deterministically, and append a hash-chained, cryptographically signed audit entry.
pub fn evaluate_train_step(
    train: &mut ReleaseTrain,
    telemetry: &StageTelemetry,
    signing_key: &AuditSigningKey,
) -> Result<TrainEvaluationResult, FastlaneError> {
    validate_train_policy(&train.policy)?;

    let from_state = train.state;
    let from_pct = train.current_rollout_pct;

    let (decision, to_state, next_stage_idx, to_pct, gate_checks, reasons) = match train.state {
        TrainState::Completed | TrainState::Halted | TrainState::RolledBack => {
            let reason = format!(
                "NO_OP: train '{}' is in terminal/paused state {}; explicit resume or new release required",
                train.train_id,
                train.state.as_str()
            );
            (
                TrainDecision::NoOp,
                train.state,
                train.current_stage_index,
                train.current_rollout_pct,
                Vec::new(),
                vec![reason],
            )
        }
        TrainState::Pending => {
            let (worst, checks, mut reasons) =
                evaluate_telemetry_gates(&train.policy, None, telemetry, false);
            match worst {
                GateOutcome::Rollback => (
                    TrainDecision::Rollback,
                    TrainState::RolledBack,
                    None,
                    0.0,
                    checks,
                    reasons,
                ),
                GateOutcome::Halt => (
                    TrainDecision::Halt,
                    TrainState::Halted,
                    None,
                    0.0,
                    checks,
                    reasons,
                ),
                GateOutcome::Hold => (
                    TrainDecision::Hold,
                    TrainState::Pending,
                    None,
                    0.0,
                    checks,
                    reasons,
                ),
                GateOutcome::Pass => {
                    let first_pct = train.policy.stages_pct.first().copied().unwrap_or(100.0);
                    let to_st = if train.policy.stages_pct.len() == 1 {
                        TrainState::Completed
                    } else {
                        TrainState::RollingOut
                    };
                    reasons.push(format!(
                        "PROMOTE: starting staged rollout at stage 0 ({first_pct:.1}%)"
                    ));
                    (
                        TrainDecision::Promote,
                        to_st,
                        Some(0),
                        first_pct,
                        checks,
                        reasons,
                    )
                }
            }
        }
        TrainState::RollingOut => {
            let cur_idx = train.current_stage_index.unwrap_or(0);
            let (worst, checks, mut reasons) =
                evaluate_telemetry_gates(&train.policy, Some(cur_idx), telemetry, true);
            match worst {
                GateOutcome::Rollback => (
                    TrainDecision::Rollback,
                    TrainState::RolledBack,
                    None,
                    0.0,
                    checks,
                    reasons,
                ),
                GateOutcome::Halt => (
                    TrainDecision::Halt,
                    TrainState::Halted,
                    Some(cur_idx),
                    from_pct,
                    checks,
                    reasons,
                ),
                GateOutcome::Hold => (
                    TrainDecision::Hold,
                    TrainState::RollingOut,
                    Some(cur_idx),
                    from_pct,
                    checks,
                    reasons,
                ),
                GateOutcome::Pass => {
                    let last_idx = train.policy.stages_pct.len().saturating_sub(1);
                    let next_idx = cur_idx.saturating_add(1).min(last_idx);
                    let next_pct = train
                        .policy
                        .stages_pct
                        .get(next_idx)
                        .copied()
                        .unwrap_or(100.0);
                    let to_st = if next_idx >= last_idx {
                        TrainState::Completed
                    } else {
                        TrainState::RollingOut
                    };
                    reasons.push(format!(
                        "PROMOTE: all telemetry & soak gates passed; advancing {from_pct:.1}% -> {next_pct:.1}%"
                    ));
                    (
                        TrainDecision::Promote,
                        to_st,
                        Some(next_idx),
                        next_pct,
                        checks,
                        reasons,
                    )
                }
            }
        }
    };

    let payload = AuditPayload {
        seq: (train.audit_trail.len() as u64) + 1,
        train_id: train.train_id.clone(),
        platform: train.platform.clone(),
        release_version: train.release_version.clone(),
        build_number: train.build_number.clone(),
        timestamp_unix: telemetry.observed_at_unix,
        from_state,
        to_state,
        from_rollout_pct: from_pct,
        to_rollout_pct: to_pct,
        decision,
        gate_checks: gate_checks.clone(),
        reasons: reasons.clone(),
        prev_entry_sha256: train.head_audit_sha256(),
    };
    let audit_entry = sign_audit_payload(payload, signing_key)?;

    train.state = to_state;
    train.current_stage_index = next_stage_idx;
    train.current_rollout_pct = to_pct;
    train.audit_trail.push(audit_entry.clone());

    Ok(TrainEvaluationResult {
        decision,
        from_state,
        to_state,
        from_rollout_pct: from_pct,
        to_rollout_pct: to_pct,
        gate_checks,
        reasons,
        audit_entry,
    })
}

/// Explicitly resume a `HALTED` release train back to `ROLLING_OUT` (or `PENDING` if halted before stage 0),
/// recording an operator-attributed signed audit entry.
pub fn resume_halted_train(
    train: &mut ReleaseTrain,
    operator: &str,
    reason: &str,
    timestamp_unix: i64,
    signing_key: &AuditSigningKey,
) -> Result<TrainEvaluationResult, FastlaneError> {
    if train.state != TrainState::Halted {
        return Err(FastlaneError::ReleaseTrainError {
            message: format!(
                "cannot resume train '{}' in state {} (only HALTED trains can be resumed)",
                train.train_id,
                train.state.as_str()
            ),
        });
    }
    let from_state = train.state;
    let from_pct = train.current_rollout_pct;
    let to_state = if train.current_stage_index.is_some() {
        TrainState::RollingOut
    } else {
        TrainState::Pending
    };
    let reasons = vec![format!(
        "RESUME by '{}': {}",
        operator.trim(),
        reason.trim()
    )];
    let payload = AuditPayload {
        seq: (train.audit_trail.len() as u64) + 1,
        train_id: train.train_id.clone(),
        platform: train.platform.clone(),
        release_version: train.release_version.clone(),
        build_number: train.build_number.clone(),
        timestamp_unix,
        from_state,
        to_state,
        from_rollout_pct: from_pct,
        to_rollout_pct: from_pct,
        decision: TrainDecision::Resume,
        gate_checks: Vec::new(),
        reasons: reasons.clone(),
        prev_entry_sha256: train.head_audit_sha256(),
    };
    let audit_entry = sign_audit_payload(payload, signing_key)?;
    train.state = to_state;
    train.audit_trail.push(audit_entry.clone());

    Ok(TrainEvaluationResult {
        decision: TrainDecision::Resume,
        from_state,
        to_state,
        from_rollout_pct: from_pct,
        to_rollout_pct: from_pct,
        gate_checks: Vec::new(),
        reasons,
        audit_entry,
    })
}

/// Manually roll back an active or halted release train to `ROLLED_BACK` (`0%`) with a signed audit record.
pub fn manual_rollback_train(
    train: &mut ReleaseTrain,
    operator: &str,
    reason: &str,
    timestamp_unix: i64,
    signing_key: &AuditSigningKey,
) -> Result<TrainEvaluationResult, FastlaneError> {
    if train.state == TrainState::RolledBack {
        return Err(FastlaneError::ReleaseTrainError {
            message: format!("train '{}' is already ROLLED_BACK", train.train_id),
        });
    }
    let from_state = train.state;
    let from_pct = train.current_rollout_pct;
    let reasons = vec![format!(
        "MANUAL ROLLBACK by '{}': {}",
        operator.trim(),
        reason.trim()
    )];
    let payload = AuditPayload {
        seq: (train.audit_trail.len() as u64) + 1,
        train_id: train.train_id.clone(),
        platform: train.platform.clone(),
        release_version: train.release_version.clone(),
        build_number: train.build_number.clone(),
        timestamp_unix,
        from_state,
        to_state: TrainState::RolledBack,
        from_rollout_pct: from_pct,
        to_rollout_pct: 0.0,
        decision: TrainDecision::Rollback,
        gate_checks: Vec::new(),
        reasons: reasons.clone(),
        prev_entry_sha256: train.head_audit_sha256(),
    };
    let audit_entry = sign_audit_payload(payload, signing_key)?;
    train.state = TrainState::RolledBack;
    train.current_stage_index = None;
    train.current_rollout_pct = 0.0;
    train.audit_trail.push(audit_entry.clone());

    Ok(TrainEvaluationResult {
        decision: TrainDecision::Rollback,
        from_state,
        to_state: TrainState::RolledBack,
        from_rollout_pct: from_pct,
        to_rollout_pct: 0.0,
        gate_checks: Vec::new(),
        reasons,
        audit_entry,
    })
}

/// Evaluate a deterministic sequence of telemetry snapshots against a release train.
pub fn simulate_release_train(
    train: &mut ReleaseTrain,
    snapshots: &[StageTelemetry],
    signing_key: &AuditSigningKey,
) -> Result<Vec<TrainEvaluationResult>, FastlaneError> {
    let mut results = Vec::with_capacity(snapshots.len());
    for snap in snapshots {
        results.push(evaluate_train_step(train, snap, signing_key)?);
    }
    Ok(results)
}

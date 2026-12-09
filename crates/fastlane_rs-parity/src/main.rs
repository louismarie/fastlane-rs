#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use fastlane_rs_core::{
    base64_decode, bump_gradle, bump_plist, decode_jwt, decrypt_match_file_auto,
    decrypt_openssl_base64, decrypt_openssl_raw, encrypt_openssl_base64_with_salt,
    encrypt_openssl_raw_with_salt, es256_public_key_pem_from_private, execute_fastfile, hex_decode,
    hex_encode, list_lanes, load_fastlane_dotenv_from_map, parse_android_metadata_map,
    parse_appfile, parse_build_log, parse_deliverfile, parse_fastfile, parse_gradle_version,
    parse_gymfile, parse_ios_metadata_map, parse_matchfile, parse_mobileprovision,
    rs256_public_key_pem_from_private, start_stateful_asc_mock, start_stateful_gplay_mock,
    validate_android_metadata, validate_ios_metadata, verify_es256_jwt, verify_rs256_jwt,
    wrap_plist_in_cms_envelope, AppStoreConnectClient, AppStoreConnectJwtConfig, BuildNumberUpdate,
    BuildTool, ChunkedTestFlightUploadParams, ExecutionConfig, FastlaneError, GooglePlayClient,
    GoogleServiceAccountJson, MockRouteResponse, OpenSslKdf, PlayBinaryReleaseParams,
    PlayTrackRelease, RecordingMockServer, StepPhase, Value, VersionBumpKind, VersionCodeUpdate,
    VersionUpdate,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command as ProcessCommand, Stdio};
use std::time::Instant;

#[derive(Debug, Parser)]
#[command(name = "fastlane_rs-parity")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Verify {
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        live_oracle: bool,
    },
    Bench,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    repo: String,
    upstream: String,
    cases: Vec<ManifestCase>,
}

#[derive(Debug, Deserialize)]
struct ManifestCase {
    id: String,
    category: Option<String>,
    description: String,
    fixture: String,
}

#[derive(Debug, Serialize)]
struct CaseReport {
    id: String,
    category: String,
    description: String,
    passed: bool,
    elapsed_us: u128,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ParityReport {
    repo: String,
    upstream: String,
    passed: usize,
    total: usize,
    pass_rate_pct: f64,
    total_elapsed_us: u128,
    live_oracle: bool,
    cases: Vec<CaseReport>,
}

fn json_to_value(v: &serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::String(n.to_string())
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(arr) => Value::Array(arr.iter().map(json_to_value).collect()),
        serde_json::Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, val) in map {
                out.insert(k.clone(), json_to_value(val));
            }
            Value::Map(out)
        }
    }
}

fn phase_label(phase: &StepPhase) -> String {
    match phase {
        StepPhase::BeforeAll => "before_all".to_string(),
        StepPhase::Lane(name) => format!("lane:{name}"),
        StepPhase::AfterAll => "after_all".to_string(),
        StepPhase::Error => "error".to_string(),
    }
}

fn parse_version_update(raw: &str) -> VersionUpdate {
    match raw {
        "patch" => VersionUpdate::Bump(VersionBumpKind::Patch),
        "minor" => VersionUpdate::Bump(VersionBumpKind::Minor),
        "major" => VersionUpdate::Bump(VersionBumpKind::Major),
        other => VersionUpdate::Set(other.to_string()),
    }
}

fn eval_lane_plan(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ff_src = fixture["fastfile"].as_str().unwrap_or("");
    let parsed = parse_fastfile(ff_src)?;

    // Optional lanes-list verification
    if let Some(expected_lanes) = fixture.get("expected_lanes").and_then(|v| v.as_array()) {
        let actual_lanes = list_lanes(&parsed);
        let actual_json: Vec<serde_json::Value> = actual_lanes
            .iter()
            .map(|l| {
                serde_json::json!({
                    "platform": l.platform,
                    "name": l.name,
                    "description": l.description,
                    "is_private": l.is_private,
                })
            })
            .collect();
        if actual_json != *expected_lanes {
            return Ok((
                false,
                format!("lanes mismatch: got {actual_json:?}, expected {expected_lanes:?}"),
            ));
        }
        if fixture.get("lane").is_none() {
            return Ok((true, format!("lanes={}", actual_lanes.len())));
        }
    }

    let plat = fixture.get("platform").and_then(|v| v.as_str());
    let lane = fixture["lane"].as_str().unwrap_or("beta");

    let mut cfg = ExecutionConfig {
        dry_run: true,
        ..ExecutionConfig::default()
    };

    if let Some(env_obj) = fixture.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                cfg.env.insert(k.clone(), s.to_string());
            }
        }
    }
    if let Some(opts_obj) = fixture.get("options").and_then(|v| v.as_object()) {
        for (k, v) in opts_obj {
            cfg.options.insert(k.clone(), json_to_value(v));
        }
    }
    if let Some(app_src) = fixture.get("appfile").and_then(|v| v.as_str()) {
        cfg.appfile = Some(parse_appfile(app_src)?);
    }
    if let Some(match_src) = fixture.get("matchfile").and_then(|v| v.as_str()) {
        cfg.matchfile = Some(parse_matchfile(match_src)?);
    }
    if let Some(deliver_src) = fixture.get("deliverfile").and_then(|v| v.as_str()) {
        cfg.deliverfile = Some(parse_deliverfile(deliver_src)?);
    }
    if let Some(gym_src) = fixture.get("gymfile").and_then(|v| v.as_str()) {
        cfg.gymfile = Some(parse_gymfile(gym_src)?);
    }

    let exec_res = execute_fastfile(&parsed, plat, lane, &cfg);

    if let Some(expected_err) = fixture.get("expected_error").and_then(|v| v.as_str()) {
        return match exec_res {
            Err(FastlaneError::PrivateLaneDirectInvocation { .. })
                if expected_err == "PrivateLaneDirectInvocation" =>
            {
                Ok((true, "rejected direct private_lane invocation".to_string()))
            }
            Err(FastlaneError::LaneNotFound { .. }) if expected_err == "LaneNotFound" => {
                Ok((true, "rejected missing lane".to_string()))
            }
            Err(other) => Ok((
                false,
                format!("unexpected error {other}, expected {expected_err}"),
            )),
            Ok(_) => Ok((
                false,
                format!("expected error {expected_err}, but lane succeeded"),
            )),
        };
    }

    let trace = exec_res?;
    let actual_steps: Vec<String> = trace.steps.iter().map(|s| s.action.clone()).collect();
    let expected_steps: Vec<String> = fixture["expected_steps"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let mut ok = actual_steps == expected_steps;
    let mut notes = vec![format!("steps={actual_steps:?}")];

    if let Some(exp_plat) = fixture.get("expected_platform").and_then(|v| v.as_str()) {
        if trace.platform != exp_plat {
            ok = false;
            notes.push(format!("platform={} != {exp_plat}", trace.platform));
        }
    }

    if let Some(exp_canon) = fixture
        .get("expected_canonical_steps")
        .and_then(|v| v.as_array())
    {
        let actual_canon: Vec<String> = trace
            .steps
            .iter()
            .map(|s| s.canonical_action.clone())
            .collect();
        let expected_canon: Vec<String> = exp_canon
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if actual_canon != expected_canon {
            ok = false;
            notes.push(format!("canonical={actual_canon:?} != {expected_canon:?}"));
        }
    }

    if let Some(exp_phases) = fixture.get("expected_phases").and_then(|v| v.as_array()) {
        let actual_phases: Vec<String> =
            trace.steps.iter().map(|s| phase_label(&s.phase)).collect();
        let expected_phases: Vec<String> = exp_phases
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if actual_phases != expected_phases {
            ok = false;
            notes.push(format!("phases={actual_phases:?} != {expected_phases:?}"));
        }
    }

    if let Some(exp_ok) = fixture.get("expected_succeeded").and_then(|v| v.as_bool()) {
        if trace.succeeded != exp_ok {
            ok = false;
            notes.push(format!("succeeded={} != {exp_ok}", trace.succeeded));
        }
    }

    if let Some(exp_err_handler) = fixture
        .get("expected_error_handler_ran")
        .and_then(|v| v.as_bool())
    {
        if trace.error_handler_ran != exp_err_handler {
            ok = false;
            notes.push(format!(
                "error_handler_ran={} != {exp_err_handler}",
                trace.error_handler_ran
            ));
        }
    }

    if let Some(kwarg_checks) = fixture
        .get("expected_step_kwargs")
        .and_then(|v| v.as_object())
    {
        for (idx_str, expected_map) in kwarg_checks {
            let idx: usize = idx_str.parse()?;
            let Some(step) = trace.steps.get(idx) else {
                ok = false;
                notes.push(format!("missing step index {idx}"));
                continue;
            };
            if let Some(obj) = expected_map.as_object() {
                for (k, exp_val) in obj {
                    let expected_v = json_to_value(exp_val);
                    if step.kwargs.get(k) != Some(&expected_v) {
                        ok = false;
                        notes.push(format!(
                            "step[{idx}].kwargs[{k}]={:?} != {expected_v:?}",
                            step.kwargs.get(k)
                        ));
                    }
                }
            }
        }
    }

    Ok((ok, notes.join("; ")))
}

fn eval_plist_bump(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let xml = fixture["plist_xml"].as_str().unwrap_or("");
    let bn = fixture
        .get("build_number")
        .and_then(|v| v.as_str())
        .map(|s| {
            if s == "increment" {
                BuildNumberUpdate::Increment
            } else {
                BuildNumberUpdate::Set(s.to_string())
            }
        });
    let ver = fixture
        .get("version")
        .and_then(|v| v.as_str())
        .map(parse_version_update);

    let res = bump_plist(xml, bn, ver)?;
    let mut ok = true;
    if let Some(exp_bn) = fixture
        .get("expected_build_number")
        .and_then(|v| v.as_str())
    {
        if res.new_build_number.as_deref() != Some(exp_bn) {
            ok = false;
        }
    }
    if let Some(exp_ver) = fixture.get("expected_version").and_then(|v| v.as_str()) {
        if res.new_version.as_deref() != Some(exp_ver) {
            ok = false;
        }
    }
    if let Some(exp_xml) = fixture.get("expected_xml").and_then(|v| v.as_str()) {
        if res.content != exp_xml {
            ok = false;
        }
    }
    Ok((
        ok,
        format!(
            "build={:?}->{:?}, version={:?}->{:?}",
            res.old_build_number, res.new_build_number, res.old_version, res.new_version
        ),
    ))
}

fn eval_gradle_bump(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let src = fixture["gradle_src"].as_str().unwrap_or("");
    let info = parse_gradle_version(src)?;
    let vc = fixture.get("version_code").and_then(|v| {
        if let Some(s) = v.as_str() {
            if s == "increment" {
                Some(VersionCodeUpdate::Increment)
            } else {
                s.parse::<u64>().ok().map(VersionCodeUpdate::Set)
            }
        } else {
            v.as_u64().map(VersionCodeUpdate::Set)
        }
    });
    let vn = fixture
        .get("version_name")
        .and_then(|v| v.as_str())
        .map(parse_version_update);

    let res = bump_gradle(src, vc, vn)?;
    let mut ok = true;
    if let Some(exp_kts) = fixture
        .get("expected_is_kotlin_dsl")
        .and_then(|v| v.as_bool())
    {
        if info.is_kotlin_dsl != exp_kts {
            ok = false;
        }
    }
    if let Some(exp_vc) = fixture
        .get("expected_version_code")
        .and_then(|v| v.as_u64())
    {
        if res.new_version_code != Some(exp_vc) {
            ok = false;
        }
    }
    if let Some(exp_vn) = fixture
        .get("expected_version_name")
        .and_then(|v| v.as_str())
    {
        if res.new_version_name.as_deref() != Some(exp_vn) {
            ok = false;
        }
    }
    if let Some(exp_src) = fixture.get("expected_gradle").and_then(|v| v.as_str()) {
        if res.content != exp_src {
            ok = false;
        }
    }
    Ok((
        ok,
        format!(
            "kts={}, code={:?}->{:?}, name={:?}->{:?}",
            info.is_kotlin_dsl,
            res.old_version_code,
            res.new_version_code,
            res.old_version_name,
            res.new_version_name
        ),
    ))
}

fn eval_jwt_es256(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let scope: Vec<String> = fixture["scope"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let cfg = AppStoreConnectJwtConfig {
        key_id: fixture["key_id"].as_str().unwrap_or("").to_string(),
        issuer_id: fixture["issuer_id"].as_str().unwrap_or("").to_string(),
        issued_at: fixture["issued_at"].as_u64().unwrap_or(0),
        ttl_seconds: fixture["ttl_seconds"].as_u64().unwrap_or(600),
        scope,
    };
    let token = cfg.build_deterministic_token(b"parity-key")?;
    let decoded = decode_jwt(&token)?;

    let mut ok = decoded.header == fixture["expected_header"]
        && decoded.claims == fixture["expected_claims"]
        && decoded.signature_len == 64;

    if let Some(bad_ttl) = fixture.get("reject_ttl_seconds").and_then(|v| v.as_u64()) {
        let bad = AppStoreConnectJwtConfig {
            ttl_seconds: bad_ttl,
            ..cfg
        };
        if bad.build_signing_input().is_ok() {
            ok = false;
        }
    }

    Ok((
        ok,
        format!(
            "alg={}, kid={}, aud={}, sig_len={}",
            decoded.header["alg"].as_str().unwrap_or(""),
            decoded.header["kid"].as_str().unwrap_or(""),
            decoded.claims["aud"].as_str().unwrap_or(""),
            decoded.signature_len
        ),
    ))
}

fn eval_jwt_es256_real(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let p8_pem = fixture["private_key_pem"].as_str().unwrap_or("");
    let pub_pem = es256_public_key_pem_from_private(p8_pem)?;
    let scope: Vec<String> = fixture["scope"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let cfg = AppStoreConnectJwtConfig {
        key_id: fixture["key_id"].as_str().unwrap_or("").to_string(),
        issuer_id: fixture["issuer_id"].as_str().unwrap_or("").to_string(),
        issued_at: fixture["issued_at"].as_u64().unwrap_or(0),
        ttl_seconds: fixture["ttl_seconds"].as_u64().unwrap_or(600),
        scope,
    };
    let token = cfg.sign_es256_pem(p8_pem)?;
    let verified = verify_es256_jwt(&token, &pub_pem)?;

    // Tampered token MUST fail verification
    let tampered = format!("{token}A");
    let tamper_rejected = verify_es256_jwt(&tampered, &pub_pem).is_err();

    let ok = verified.header == fixture["expected_header"]
        && verified.claims == fixture["expected_claims"]
        && verified.signature_len == 64
        && tamper_rejected;

    Ok((
        ok,
        format!(
            "ES256 P-256 verified=true, sig_len={}, tamper_rejected={tamper_rejected}",
            verified.signature_len
        ),
    ))
}

fn eval_jwt_rs256_oauth(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sa_json = serde_json::to_string(&fixture["service_account"])?;
    let sa = GoogleServiceAccountJson::from_json_str(&sa_json)?;
    let issued_at = fixture["issued_at"].as_u64().unwrap_or(1_700_000_000);
    let ttl = fixture["ttl_seconds"].as_u64().unwrap_or(3600);
    let pub_pem = rs256_public_key_pem_from_private(&sa.private_key)?;

    let assertion = sa.sign_oauth_assertion(issued_at, ttl)?;
    let verified = verify_rs256_jwt(&assertion, &pub_pem)?;
    let tamper_rejected = verify_rs256_jwt(&format!("{assertion}X"), &pub_pem).is_err();

    let server = start_stateful_gplay_mock(Some(pub_pem), 100)?;
    let oauth_resp = sa.exchange_oauth_token(&server.base_url(), issued_at, ttl)?;
    let recorded = server.finish();

    let ok = verified.header["alg"] == "RS256"
        && verified.claims["iss"] == sa.client_email
        && verified.signature_len == 256
        && tamper_rejected
        && oauth_resp.token_type == "Bearer"
        && !oauth_resp.access_token.is_empty()
        && recorded.len() == 1
        && recorded[0].path == "/token";

    Ok((
        ok,
        format!(
            "RS256 verified=true, sig_len={}, oauth_token={}, tamper_rejected={tamper_rejected}",
            verified.signature_len, oauth_resp.token_type
        ),
    ))
}

fn run_openssl_cmd(args: &[&str], stdin_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = ProcessCommand::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed spawning openssl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .map_err(|e| format!("failed writing stdin to openssl: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for openssl: {e}"))?;
    if !output.status.success() {
        return Err(format!("openssl exited with {}", output.status));
    }
    Ok(output.stdout)
}

fn eval_match_vault_openssl(
    fixture: &serde_json::Value,
    run_external_openssl: bool,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let plaintext = fixture["plaintext"].as_str().unwrap_or("").as_bytes();
    let passphrase = fixture["passphrase"].as_str().unwrap_or("");
    let salt_hex = fixture["salt_hex"].as_str().unwrap_or("0102030405060708");
    let salt_vec = hex_decode(salt_hex)?;
    let mut salt = [0u8; 8];
    if salt_vec.len() == 8 {
        salt.copy_from_slice(&salt_vec);
    }

    let kdf_name = fixture["kdf"].as_str().unwrap_or("pbkdf2_sha256");
    let iterations = fixture["iterations"].as_u64().unwrap_or(10_000) as u32;
    let kdf = match kdf_name {
        "evp_bytes_to_key_md5" => OpenSslKdf::EvpBytesToKeyMd5,
        _ => OpenSslKdf::Pbkdf2Sha256 { iterations },
    };

    let raw_ct = encrypt_openssl_raw_with_salt(plaintext, passphrase, salt, kdf)?;
    let b64_ct = encrypt_openssl_base64_with_salt(plaintext, passphrase, salt, kdf)?;

    let (dec_raw, dec_salt) = decrypt_openssl_raw(&raw_ct, passphrase, kdf)?;
    let (dec_b64, _) = decrypt_openssl_base64(&b64_ct, passphrase, kdf)?;
    let dec_auto = decrypt_match_file_auto(b64_ct.as_bytes(), passphrase)?;

    let mut ok = dec_raw == plaintext
        && dec_salt == salt
        && dec_b64 == plaintext
        && dec_auto.plaintext == plaintext
        && dec_auto.was_base64;

    if let Some(exp_b64) = fixture
        .get("expected_salted_base64")
        .and_then(|v| v.as_str())
    {
        let exp_bytes = base64_decode(exp_b64)?;
        if raw_ct != exp_bytes {
            ok = false;
        }
    }

    // Wrong passphrase must fail
    if decrypt_openssl_raw(&raw_ct, "wrong-passphrase-xyz", kdf).is_ok() {
        ok = false;
    }

    let mut openssl_note = "pure-rust";
    if run_external_openssl
        && fixture
            .get("verify_live_openssl")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        let pass_arg = format!("pass:{passphrase}");
        let iter_arg = iterations.to_string();
        let (enc_args, dec_args): (Vec<&str>, Vec<&str>) = match kdf {
            OpenSslKdf::Pbkdf2Sha256 { .. } => (
                vec![
                    "enc",
                    "-aes-256-cbc",
                    "-pbkdf2",
                    "-iter",
                    &iter_arg,
                    "-md",
                    "sha256",
                    "-pass",
                    &pass_arg,
                ],
                vec![
                    "enc",
                    "-d",
                    "-aes-256-cbc",
                    "-pbkdf2",
                    "-iter",
                    &iter_arg,
                    "-md",
                    "sha256",
                    "-pass",
                    &pass_arg,
                ],
            ),
            OpenSslKdf::EvpBytesToKeyMd5 => (
                vec!["enc", "-aes-256-cbc", "-md", "md5", "-pass", &pass_arg],
                vec![
                    "enc",
                    "-d",
                    "-aes-256-cbc",
                    "-md",
                    "md5",
                    "-pass",
                    &pass_arg,
                ],
            ),
        };

        // Direction 1: real openssl encrypts -> fastlane-rs decrypts
        let ossl_ct = run_openssl_cmd(&enc_args, plaintext)?;
        let (rust_dec, _) = decrypt_openssl_raw(&ossl_ct, passphrase, kdf)?;
        if rust_dec != plaintext {
            ok = false;
        }

        // Direction 2: fastlane-rs encrypts -> real openssl decrypts
        let ossl_dec = run_openssl_cmd(&dec_args, &raw_ct)?;
        if ossl_dec != plaintext {
            ok = false;
        }
        openssl_note = "live-openssl-bidirectional";
    }

    Ok((
        ok,
        format!("kdf={kdf_name}, salt={salt_hex}, interop={openssl_note}"),
    ))
}

fn eval_mobileprovision(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let xml = fixture["plist_xml"].as_str().unwrap_or("");
    let cms_bytes = wrap_plist_in_cms_envelope(xml);
    let profile = parse_mobileprovision(&cms_bytes)?;

    let mut ok = true;
    if let Some(exp) = fixture.get("expected_uuid").and_then(|v| v.as_str()) {
        if profile.uuid != exp {
            ok = false;
        }
    }
    if let Some(exp) = fixture.get("expected_app_id_name").and_then(|v| v.as_str()) {
        if profile.app_id_name != exp {
            ok = false;
        }
    }
    if let Some(exp) = fixture
        .get("expected_expiration_date")
        .and_then(|v| v.as_str())
    {
        if profile.expiration_date != exp {
            ok = false;
        }
    }
    if let Some(exp_teams) = fixture
        .get("expected_team_identifier")
        .and_then(|v| v.as_array())
    {
        let exp_vec: Vec<String> = exp_teams
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if profile.team_identifier != exp_vec {
            ok = false;
        }
    }
    if let Some(exp_devs) = fixture
        .get("expected_provisioned_devices")
        .and_then(|v| v.as_array())
    {
        let exp_vec: Vec<String> = exp_devs
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if profile.provisioned_devices != exp_vec {
            ok = false;
        }
    }
    if let Some(exp_type) = fixture
        .get("expected_profile_type")
        .and_then(|v| v.as_str())
    {
        let actual_type = serde_json::to_value(profile.profile_type)?;
        if actual_type.as_str() != Some(exp_type) {
            ok = false;
        }
    }
    if let Some(exp_ent) = fixture
        .get("expected_entitlements")
        .and_then(|v| v.as_object())
    {
        let actual_ent = serde_json::to_value(&profile.entitlements)?;
        for (k, v) in exp_ent {
            if actual_ent.get(k) != Some(v) {
                ok = false;
            }
        }
    }

    Ok((
        ok,
        format!(
            "uuid={}, type={:?}, devices={}, entitlements={}",
            profile.uuid,
            profile.profile_type,
            profile.provisioned_devices.len(),
            profile.entitlements.len()
        ),
    ))
}

fn eval_metadata_validate(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let platform = fixture["platform"].as_str().unwrap_or("ios");
    let mut files = BTreeMap::new();
    if let Some(obj) = fixture.get("files").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                files.insert(k.clone(), s.to_string());
            } else if let Some(rep) = v.as_object() {
                let ch = rep
                    .get("repeat_char")
                    .and_then(|x| x.as_str())
                    .unwrap_or("a");
                let count = rep.get("count").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                files.insert(k.clone(), ch.repeat(count));
            }
        }
    }

    let report = match platform {
        "android" => {
            let meta = parse_android_metadata_map(&files);
            validate_android_metadata(&meta)
        }
        _ => {
            let meta = parse_ios_metadata_map(&files);
            validate_ios_metadata(&meta)
        }
    };

    let mut ok = true;
    if let Some(exp_valid) = fixture.get("expected_valid").and_then(|v| v.as_bool()) {
        if report.valid != exp_valid {
            ok = false;
        }
    }
    if let Some(exp_locales) = fixture
        .get("expected_locale_count")
        .and_then(|v| v.as_u64())
    {
        if report.locale_count != exp_locales as usize {
            ok = false;
        }
    }
    if let Some(exp_err_fields) = fixture
        .get("expected_error_fields")
        .and_then(|v| v.as_array())
    {
        let actual_fields: Vec<String> = report
            .errors
            .iter()
            .map(|e| format!("{}/{}", e.locale.as_deref().unwrap_or(""), e.field))
            .collect();
        let expected_fields: Vec<String> = exp_err_fields
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(String::from)
            .collect();
        if actual_fields != expected_fields {
            return Ok((
                false,
                format!(
                    "error fields mismatch: got {actual_fields:?}, expected {expected_fields:?}"
                ),
            ));
        }
    }

    Ok((
        ok,
        format!(
            "platform={}, valid={}, locales={}, errors={}, warnings={}",
            report.platform,
            report.valid,
            report.locale_count,
            report.errors.len(),
            report.warnings.len()
        ),
    ))
}

fn eval_build_log_parse(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tool = match fixture["tool"].as_str().unwrap_or("xcodebuild") {
        "gradle" => BuildTool::Gradle,
        _ => BuildTool::Xcodebuild,
    };
    let log = fixture["log"].as_str().unwrap_or("");
    let report = parse_build_log(tool, log);
    let junit = report.to_junit_xml();

    let mut ok = true;
    if let Some(exp_ok) = fixture.get("expected_succeeded").and_then(|v| v.as_bool()) {
        if report.succeeded != Some(exp_ok) {
            ok = false;
        }
    }
    if let Some(n) = fixture.get("expected_errors").and_then(|v| v.as_u64()) {
        if report.errors.len() != n as usize {
            ok = false;
        }
    }
    if let Some(n) = fixture.get("expected_warnings").and_then(|v| v.as_u64()) {
        if report.warnings.len() != n as usize {
            ok = false;
        }
    }
    if let Some(n) = fixture.get("expected_total_tests").and_then(|v| v.as_u64()) {
        if report.total_tests != n as usize {
            ok = false;
        }
    }
    if let Some(n) = fixture
        .get("expected_total_failures")
        .and_then(|v| v.as_u64())
    {
        if report.total_failures != n as usize {
            ok = false;
        }
    }
    if let Some(n) = fixture
        .get("expected_total_skipped")
        .and_then(|v| v.as_u64())
    {
        if report.total_skipped != n as usize {
            ok = false;
        }
    }
    if let Some(subs) = fixture
        .get("expected_junit_contains")
        .and_then(|v| v.as_array())
    {
        for sub in subs {
            if let Some(s) = sub.as_str() {
                if !junit.contains(s) {
                    ok = false;
                }
            }
        }
    }

    Ok((
        ok,
        format!(
            "tool={:?}, errors={}, warnings={}, tests={} (failed={}, skipped={})",
            tool,
            report.errors.len(),
            report.warnings.len(),
            report.total_tests,
            report.total_failures,
            report.total_skipped
        ),
    ))
}

fn eval_dotenv_precedence(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut base_env = BTreeMap::new();
    if let Some(obj) = fixture.get("base_env").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                base_env.insert(k.clone(), s.to_string());
            }
        }
    }
    let mut files = BTreeMap::new();
    if let Some(obj) = fixture.get("files").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                files.insert(k.clone(), s.to_string());
            }
        }
    }
    let flavors: Vec<String> = fixture
        .get("flavors")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let resolved = load_fastlane_dotenv_from_map(&base_env, &files, &flavors)?;
    let mut checked = 0usize;
    if let Some(exp) = fixture.get("expected_env").and_then(|v| v.as_object()) {
        for (k, v) in exp {
            checked += 1;
            if resolved.get(k).map(String::as_str) != v.as_str() {
                return Ok((
                    false,
                    format!("env[{k}]={:?}, expected {:?}", resolved.get(k), v.as_str()),
                ));
            }
        }
    }
    Ok((true, format!("flavors={flavors:?}, checked={checked} keys")))
}

fn eval_stateful_testflight(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let p8_pem = fixture["private_key_pem"].as_str().unwrap_or("");
    let pub_pem = es256_public_key_pem_from_private(p8_pem)?;
    let chunk_size = fixture["chunk_size"].as_u64().unwrap_or(64) as usize;
    let payload_size = fixture["payload_size"].as_u64().unwrap_or(200) as usize;
    let payload: Vec<u8> = (0..payload_size)
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();

    let server = start_stateful_asc_mock(Some(pub_pem), chunk_size)?;
    let jwt = AppStoreConnectJwtConfig {
        key_id: fixture["key_id"].as_str().unwrap_or("KEY99").to_string(),
        issuer_id: fixture["issuer_id"]
            .as_str()
            .unwrap_or("ISS-99")
            .to_string(),
        issued_at: 1_700_000_000,
        ttl_seconds: 600,
        scope: Vec::new(),
    }
    .sign_es256_pem(p8_pem)?;

    let client = AppStoreConnectClient::new(server.base_url(), jwt);
    let res = client.run_chunked_testflight_upload(&ChunkedTestFlightUploadParams {
        bundle_id: fixture["bundle_id"]
            .as_str()
            .unwrap_or("com.example.ios")
            .to_string(),
        short_version: fixture["short_version"]
            .as_str()
            .unwrap_or("2.0.0")
            .to_string(),
        build_version: fixture["build_version"]
            .as_str()
            .unwrap_or("100")
            .to_string(),
        platform: "IOS".to_string(),
        file_name: fixture["file_name"]
            .as_str()
            .unwrap_or("MyApp.ipa")
            .to_string(),
        payload,
        beta_group_id: fixture
            .get("beta_group_id")
            .and_then(|v| v.as_str())
            .map(String::from),
        whats_new: fixture
            .get("whats_new")
            .and_then(|v| v.as_str())
            .map(String::from),
        submit_for_review: fixture
            .get("submit_for_review")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    })?;
    let recorded = server.finish();

    let exp_chunks = fixture["expected_chunks"].as_u64().unwrap_or(1) as usize;
    let exp_reqs = fixture["expected_request_count"].as_u64().unwrap_or(0) as usize;
    let ok = res.chunks_uploaded == exp_chunks
        && res.total_bytes == payload_size
        && recorded.len() == exp_reqs
        && !res.build_id.is_empty()
        && res.file_sha256.len() == 64
        && res.file_md5.len() == 32;

    Ok((
        ok,
        format!(
            "chunks={}, bytes={}, http_calls={}, build_id={}, sha256={}..",
            res.chunks_uploaded,
            res.total_bytes,
            recorded.len(),
            res.build_id,
            &res.file_sha256[..12]
        ),
    ))
}

fn eval_stateful_google_play(
    fixture: &serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sa_json = serde_json::to_string(&fixture["service_account"])?;
    let sa = GoogleServiceAccountJson::from_json_str(&sa_json)?;
    let rsa_pub_pem = rs256_public_key_pem_from_private(&sa.private_key)?;
    let start_vc = fixture["starting_version_code"].as_i64().unwrap_or(500);
    let aab_size = fixture["aab_size"].as_u64().unwrap_or(256) as usize;
    let aab_bytes: Vec<u8> = (0..aab_size).map(|i| ((i * 19 + 7) & 0xff) as u8).collect();
    let expected_sha = hex_encode(&fastlane_rs_core::sha256(&aab_bytes));

    let server = start_stateful_gplay_mock(Some(rsa_pub_pem), start_vc)?;
    let oauth = sa.exchange_oauth_token(&server.base_url(), 1_700_000_000, 3600)?;

    let mut release_notes = BTreeMap::new();
    if let Some(obj) = fixture.get("release_notes").and_then(|v| v.as_object()) {
        for (lang, text) in obj {
            if let Some(s) = text.as_str() {
                release_notes.insert(lang.clone(), s.to_string());
            }
        }
    }

    let client = GooglePlayClient::new(server.base_url(), oauth.access_token);
    let res = client.run_binary_play_release(&PlayBinaryReleaseParams {
        package_name: fixture["package_name"]
            .as_str()
            .unwrap_or("com.example.android")
            .to_string(),
        track: fixture["track"]
            .as_str()
            .unwrap_or("production")
            .to_string(),
        aab_bytes,
        release: PlayTrackRelease {
            name: fixture["release_name"]
                .as_str()
                .unwrap_or("3.0.0")
                .to_string(),
            status: fixture["release_status"]
                .as_str()
                .unwrap_or("inProgress")
                .to_string(),
            version_codes: Vec::new(),
            release_notes,
            rollout_fraction: fixture
                .get("rollout_fraction")
                .and_then(|v| v.as_str())
                .map(String::from),
        },
    })?;
    let recorded = server.finish();

    let ok = res.committed
        && res.uploaded_version_code == start_vc
        && res.uploaded_sha256 == expected_sha
        && recorded.len() == 5
        && recorded[0].path == "/token"
        && recorded[4].path.ends_with(":commit");

    Ok((
        ok,
        format!(
            "oauth+4 Play calls verified, edit={}, vc={}, committed={}",
            res.edit_id, res.uploaded_version_code, res.committed
        ),
    ))
}

fn parse_mock_routes(fixture: &serde_json::Value) -> BTreeMap<(String, String), MockRouteResponse> {
    let mut routes = BTreeMap::new();
    if let Some(arr) = fixture.get("mock_routes").and_then(|v| v.as_array()) {
        for r in arr {
            let method = r["method"].as_str().unwrap_or("GET").to_string();
            let path = r["path"].as_str().unwrap_or("/").to_string();
            let status = r["status"].as_u64().unwrap_or(200) as u16;
            let body = r
                .get("response")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            routes.insert((method, path), MockRouteResponse::status_json(status, body));
        }
    }
    routes
}

fn verify_recorded_requests(
    recorded: &[fastlane_rs_core::RecordedRequest],
    expected: &[serde_json::Value],
    verify_es256_bearer: bool,
) -> (bool, String) {
    if recorded.len() != expected.len() {
        return (
            false,
            format!(
                "recorded {} HTTP requests, expected {}",
                recorded.len(),
                expected.len()
            ),
        );
    }

    let mut paths = Vec::new();
    for (idx, (rec, exp)) in recorded.iter().zip(expected.iter()).enumerate() {
        let exp_method = exp["method"].as_str().unwrap_or("");
        let exp_path = exp["path"].as_str().unwrap_or("");
        if rec.method != exp_method || rec.path != exp_path {
            return (
                false,
                format!(
                    "req[{idx}] {} {} != {} {}",
                    rec.method, rec.path, exp_method, exp_path
                ),
            );
        }
        if let Some(exp_auth_prefix) = exp.get("auth_prefix").and_then(|v| v.as_str()) {
            let actual_auth = rec
                .headers
                .get("authorization")
                .map(String::as_str)
                .unwrap_or("");
            if !actual_auth.starts_with(exp_auth_prefix) {
                return (
                    false,
                    format!("req[{idx}] missing Authorization prefix '{exp_auth_prefix}'"),
                );
            }
            if verify_es256_bearer {
                let token = actual_auth.trim_start_matches("Bearer ");
                match decode_jwt(token) {
                    Ok(decoded)
                        if decoded.header["alg"] == "ES256"
                            && decoded.claims["aud"] == "appstoreconnect-v1"
                            && decoded.signature_len == 64 => {}
                    _ => {
                        return (
                            false,
                            format!("req[{idx}] Authorization JWT failed ES256 validation"),
                        );
                    }
                }
            }
        }
        if let Some(exp_json) = exp.get("json_body") {
            if !exp_json.is_null() && rec.json_body.as_ref() != Some(exp_json) {
                return (
                    false,
                    format!(
                        "req[{idx}] body mismatch: got {:?}, expected {exp_json}",
                        rec.json_body
                    ),
                );
            }
        }
        paths.push(format!("{} {}", rec.method, rec.path));
    }

    (
        true,
        format!(
            "{} HTTP calls verified: [{}]",
            paths.len(),
            paths.join(", ")
        ),
    )
}

fn eval_http_mock(
    fixture: &serde_json::Value,
    is_testflight: bool,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let routes = parse_mock_routes(fixture);
    let server = RecordingMockServer::start(routes)?;

    let ff_src = fixture["fastfile"].as_str().unwrap_or("");
    let parsed = parse_fastfile(ff_src)?;
    let plat = fixture.get("platform").and_then(|v| v.as_str());
    let lane = fixture["lane"].as_str().unwrap_or("beta");

    let mut cfg = ExecutionConfig {
        dry_run: false,
        ..ExecutionConfig::default()
    };
    if is_testflight {
        cfg.asc_base_url = Some(server.base_url());
    } else {
        cfg.gplay_base_url = Some(server.base_url());
    }
    if let Some(env_obj) = fixture.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                cfg.env.insert(k.clone(), s.to_string());
            }
        }
    }

    let trace = execute_fastfile(&parsed, plat, lane, &cfg)?;
    let recorded = server.finish();

    if !trace.succeeded {
        return Ok((false, format!("lane execution failed: {:?}", trace.error)));
    }

    let expected_reqs = fixture["expected_requests"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    Ok(verify_recorded_requests(
        &recorded,
        &expected_reqs,
        is_testflight,
    ))
}

fn eval_fixture(
    fixture: serde_json::Value,
    run_external_openssl: bool,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let kind = fixture
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("lane_plan");
    match kind {
        "lane_plan" => eval_lane_plan(&fixture),
        "plist_bump" => eval_plist_bump(&fixture),
        "gradle_bump" => eval_gradle_bump(&fixture),
        "jwt_es256" => eval_jwt_es256(&fixture),
        "jwt_es256_real" => eval_jwt_es256_real(&fixture),
        "jwt_rs256_oauth" => eval_jwt_rs256_oauth(&fixture),
        "match_vault_openssl" => eval_match_vault_openssl(&fixture, run_external_openssl),
        "mobileprovision" => eval_mobileprovision(&fixture),
        "metadata_validate" => eval_metadata_validate(&fixture),
        "build_log_parse" => eval_build_log_parse(&fixture),
        "dotenv_precedence" => eval_dotenv_precedence(&fixture),
        "http_mock_testflight" => eval_http_mock(&fixture, true),
        "http_mock_google_play" => eval_http_mock(&fixture, false),
        "stateful_http_testflight" => eval_stateful_testflight(&fixture),
        "stateful_http_google_play" => eval_stateful_google_play(&fixture),
        other => Err(format!("unknown fixture kind: {other}").into()),
    }
}

fn run_verify(
    strict: bool,
    live_oracle: bool,
    write_outputs: bool,
    run_external_openssl: bool,
) -> Result<ParityReport, Box<dyn std::error::Error>> {
    let manifest_path = PathBuf::from("parity/manifest.json");
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut total_elapsed_us = 0u128;

    for c in &manifest.cases {
        let fixture_str = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
        let fixture: serde_json::Value = serde_json::from_str(&fixture_str)?;
        let t0 = Instant::now();
        let (ok, detail) = eval_fixture(fixture, run_external_openssl)?;
        let elapsed_us = t0.elapsed().as_micros();
        total_elapsed_us += elapsed_us;
        if ok {
            passed += 1;
        }
        results.push(CaseReport {
            id: c.id.clone(),
            category: c.category.clone().unwrap_or_else(|| "dsl".to_string()),
            description: c.description.clone(),
            passed: ok,
            elapsed_us,
            detail,
        });
    }

    let total = results.len();
    let pass_rate_pct = if total == 0 {
        100.0
    } else {
        (passed as f64) * 100.0 / (total as f64)
    };
    let report = ParityReport {
        repo: manifest.repo.clone(),
        upstream: manifest.upstream.clone(),
        passed,
        total,
        pass_rate_pct,
        total_elapsed_us,
        live_oracle,
        cases: results,
    };

    if write_outputs {
        fs::write(
            "parity/parity-report.json",
            serde_json::to_string_pretty(&report)?,
        )?;

        let mut md = format!(
            "# Parity Scoreboard — {}\n\nUpstream target: `{}`\n\n**Recorded Corpus Score:** `{}/{}` ({:.1}%) — Total eval time: `{:.2} ms`\n\n| Case | Category | Status | Time (us) | Detail |\n|---|---|---|---:|---|\n",
            report.repo,
            report.upstream,
            report.passed,
            report.total,
            report.pass_rate_pct,
            (report.total_elapsed_us as f64) / 1000.0
        );
        for c in &report.cases {
            let icon = if c.passed { "PASS" } else { "FAIL" };
            md.push_str(&format!(
                "| `{}` | `{}` | {icon} | {} | {} |\n",
                c.id,
                c.category,
                c.elapsed_us,
                c.detail.replace('|', "\\|")
            ));
        }
        fs::write("PARITY.md", md)?;
        println!(
            "Parity: {}/{} ({:.1}%) in {:.2} ms",
            report.passed,
            report.total,
            report.pass_rate_pct,
            (report.total_elapsed_us as f64) / 1000.0
        );
    }

    if strict && passed != total {
        return Err(format!("parity gate failed: {}/{}", passed, total).into());
    }
    Ok(report)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Verify {
            strict,
            live_oracle,
        } => {
            let _ = run_verify(strict, live_oracle, true, true)?;
            Ok(())
        }
        Command::Bench => {
            // Measure pure Fastfile parse throughput + full parity corpus iterations
            let sample_ff =
                fs::read_to_string("parity/fixtures/03_ios_multi_lane_private_hooks.json")?;
            let sample_json: serde_json::Value = serde_json::from_str(&sample_ff)?;
            let ff_src = sample_json["fastfile"].as_str().unwrap_or("");
            let t_parse = Instant::now();
            for _ in 0..10_000 {
                let _ = parse_fastfile(ff_src)?;
            }
            let parse_ms = t_parse.elapsed().as_secs_f64() * 1000.0;
            println!(
                "10,000 Fastfile parses completed in {parse_ms:.2} ms ({:.2} us/parse)",
                (parse_ms * 1000.0) / 10_000.0
            );

            let t0 = Instant::now();
            let mut last_total = 0usize;
            let iters = 25;
            for _ in 0..iters {
                let r = run_verify(true, false, false, false)?;
                last_total = r.total;
            }
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{iters} full parity iterations ({last_total} fixtures/iter, including real ES256/RS256 signing, PBKDF2-SHA256 AES-256-CBC, and stateful TCP/HTTP mock servers) completed in {elapsed_ms:.2} ms ({:.2} ms/iter)",
                elapsed_ms / (iters as f64)
            );
            Ok(())
        }
    }
}

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use fastlane_rs_core::{
    bump_gradle, bump_plist, decode_jwt, execute_fastfile, list_lanes, parse_appfile,
    parse_fastfile, parse_gradle_version, parse_matchfile, AppStoreConnectJwtConfig,
    BuildNumberUpdate, ExecutionConfig, FastlaneError, MockRouteResponse, RecordingMockServer,
    StepPhase, Value, VersionBumpKind, VersionCodeUpdate, VersionUpdate,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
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

fn eval_fixture(fixture: serde_json::Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let kind = fixture
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("lane_plan");
    match kind {
        "lane_plan" => eval_lane_plan(&fixture),
        "plist_bump" => eval_plist_bump(&fixture),
        "gradle_bump" => eval_gradle_bump(&fixture),
        "jwt_es256" => eval_jwt_es256(&fixture),
        "http_mock_testflight" => eval_http_mock(&fixture, true),
        "http_mock_google_play" => eval_http_mock(&fixture, false),
        other => Err(format!("unknown fixture kind: {other}").into()),
    }
}

fn run_verify(
    strict: bool,
    live_oracle: bool,
    write_outputs: bool,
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
        let (ok, detail) = eval_fixture(fixture)?;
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
            let _ = run_verify(strict, live_oracle, true)?;
            Ok(())
        }
        Command::Bench => {
            let t0 = Instant::now();
            let mut last_total = 0usize;
            for _ in 0..100 {
                let r = run_verify(true, false, false)?;
                last_total = r.total;
            }
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "100 full parity iterations ({last_total} fixtures/iter, including live local TCP/HTTP mock servers) completed in {elapsed_ms:.2} ms ({:.2} ms/iter)",
                elapsed_ms / 100.0
            );
            Ok(())
        }
    }
}

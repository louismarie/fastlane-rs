use crate::ast::Value;
use crate::error::FastlaneError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompiledCommand {
    pub program: String,
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export_args: Vec<String>,
}

impl CompiledCommand {
    pub fn full_argv(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(1 + self.args.len());
        out.push(self.program.clone());
        out.extend(self.args.iter().cloned());
        out
    }

    pub fn to_display_command(&self) -> String {
        self.full_argv()
            .into_iter()
            .map(|a| shell_quote_if_needed(&a))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Deterministically compile Fastlane `gym` / `build_app` options into exact `xcodebuild` argv
/// (archive command + `-exportArchive` command).
pub fn compile_gym_command(
    kwargs: &BTreeMap<String, Value>,
) -> Result<CompiledCommand, FastlaneError> {
    let mut args = Vec::new();

    if let Some(ws) = kwargs.get("workspace").and_then(Value::as_str) {
        args.push("-workspace".to_string());
        args.push(ws.to_string());
    } else if let Some(proj) = kwargs.get("project").and_then(Value::as_str) {
        args.push("-project".to_string());
        args.push(proj.to_string());
    }

    if let Some(scheme) = kwargs.get("scheme").and_then(Value::as_str) {
        args.push("-scheme".to_string());
        args.push(scheme.to_string());
    }

    if let Some(cfg) = kwargs.get("configuration").and_then(Value::as_str) {
        args.push("-configuration".to_string());
        args.push(cfg.to_string());
    }

    if let Some(sdk) = kwargs.get("sdk").and_then(Value::as_str) {
        args.push("-sdk".to_string());
        args.push(sdk.to_string());
    }

    let destination = kwargs
        .get("destination")
        .and_then(Value::as_str)
        .unwrap_or("generic/platform=iOS");
    args.push("-destination".to_string());
    args.push(destination.to_string());

    if let Some(dd) = kwargs.get("derived_data_path").and_then(Value::as_str) {
        args.push("-derivedDataPath".to_string());
        args.push(dd.to_string());
    }

    let output_dir = kwargs
        .get("output_directory")
        .and_then(Value::as_str)
        .unwrap_or(".");
    let scheme_name = kwargs
        .get("scheme")
        .and_then(Value::as_str)
        .unwrap_or("App");
    let archive_path = kwargs
        .get("archive_path")
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| format!("{output_dir}/{scheme_name}.xcarchive"));
    args.push("-archivePath".to_string());
    args.push(archive_path.clone());

    if kwargs.get("clean").and_then(Value::as_bool) == Some(true) {
        args.push("clean".to_string());
    }
    args.push("archive".to_string());

    if kwargs.get("skip_codesigning").and_then(Value::as_bool) == Some(true) {
        args.push("CODE_SIGN_IDENTITY=".to_string());
        args.push("CODE_SIGNING_REQUIRED=NO".to_string());
        args.push("CODE_SIGNING_ALLOWED=NO".to_string());
    }

    append_xcargs(kwargs.get("xcargs"), &mut args);

    // Build secondary `-exportArchive` argv unless `skip_package_ipa: true`
    let mut export_args = Vec::new();
    if kwargs.get("skip_package_ipa").and_then(Value::as_bool) != Some(true) {
        let export_plist = kwargs
            .get("export_options_plist")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| format!("{output_dir}/ExportOptions.plist"));
        export_args.push("-exportArchive".to_string());
        export_args.push("-archivePath".to_string());
        export_args.push(archive_path);
        export_args.push("-exportOptionsPlist".to_string());
        export_args.push(export_plist);
        export_args.push("-exportPath".to_string());
        export_args.push(output_dir.to_string());
    }

    Ok(CompiledCommand {
        program: "xcodebuild".to_string(),
        args,
        export_args,
    })
}

/// Deterministically compile Fastlane `scan` / `run_tests` options into exact `xcodebuild` test argv.
pub fn compile_scan_command(
    kwargs: &BTreeMap<String, Value>,
) -> Result<CompiledCommand, FastlaneError> {
    let mut args = Vec::new();

    if let Some(ws) = kwargs.get("workspace").and_then(Value::as_str) {
        args.push("-workspace".to_string());
        args.push(ws.to_string());
    } else if let Some(proj) = kwargs.get("project").and_then(Value::as_str) {
        args.push("-project".to_string());
        args.push(proj.to_string());
    }

    if let Some(scheme) = kwargs.get("scheme").and_then(Value::as_str) {
        args.push("-scheme".to_string());
        args.push(scheme.to_string());
    }

    if let Some(cfg) = kwargs.get("configuration").and_then(Value::as_str) {
        args.push("-configuration".to_string());
        args.push(cfg.to_string());
    }

    if let Some(sdk) = kwargs.get("sdk").and_then(Value::as_str) {
        args.push("-sdk".to_string());
        args.push(sdk.to_string());
    }

    if let Some(devices) = kwargs.get("devices").and_then(Value::as_array) {
        for dev in devices {
            let d = dev.to_display_string();
            args.push("-destination".to_string());
            args.push(format_simulator_destination(&d));
        }
    } else if let Some(dev) = kwargs.get("device").and_then(Value::as_str) {
        args.push("-destination".to_string());
        args.push(format_simulator_destination(dev));
    } else if let Some(dest) = kwargs.get("destination").and_then(Value::as_str) {
        args.push("-destination".to_string());
        args.push(dest.to_string());
    }

    if let Some(dd) = kwargs.get("derived_data_path").and_then(Value::as_str) {
        args.push("-derivedDataPath".to_string());
        args.push(dd.to_string());
    }

    if let Some(rb) = kwargs.get("result_bundle_path").and_then(Value::as_str) {
        args.push("-resultBundlePath".to_string());
        args.push(rb.to_string());
    }

    if let Some(tp) = kwargs.get("testplan").and_then(Value::as_str) {
        args.push("-testPlan".to_string());
        args.push(tp.to_string());
    }

    if let Some(cov) = kwargs.get("code_coverage").and_then(Value::as_bool) {
        args.push("-enableCodeCoverage".to_string());
        args.push(if cov { "YES" } else { "NO" }.to_string());
    }

    if let Some(only) = kwargs.get("only_testing") {
        for target in value_to_string_list(only) {
            args.push(format!("-only-testing:{target}"));
        }
    }

    if let Some(skip) = kwargs.get("skip_testing") {
        for target in value_to_string_list(skip) {
            args.push(format!("-skip-testing:{target}"));
        }
    }

    if kwargs.get("clean").and_then(Value::as_bool) == Some(true) {
        args.push("clean".to_string());
    }
    if kwargs.get("build_for_testing").and_then(Value::as_bool) == Some(true) {
        args.push("build-for-testing".to_string());
    } else if kwargs.get("test_without_building").and_then(Value::as_bool) == Some(true) {
        args.push("test-without-building".to_string());
    } else {
        args.push("test".to_string());
    }

    append_xcargs(kwargs.get("xcargs"), &mut args);

    Ok(CompiledCommand {
        program: "xcodebuild".to_string(),
        args,
        export_args: Vec::new(),
    })
}

/// Deterministically compile Fastlane `gradle` options into exact `./gradlew` argv.
pub fn compile_gradle_command(
    kwargs: &BTreeMap<String, Value>,
) -> Result<CompiledCommand, FastlaneError> {
    let program = kwargs
        .get("gradle_path")
        .and_then(Value::as_str)
        .unwrap_or("./gradlew")
        .to_string();

    let mut args = Vec::new();

    if let Some(project_dir) = kwargs.get("project_dir").and_then(Value::as_str) {
        args.push("-p".to_string());
        args.push(project_dir.to_string());
    }

    let flavor = kwargs.get("flavor").and_then(Value::as_str).unwrap_or("");
    let build_type = kwargs
        .get("build_type")
        .and_then(Value::as_str)
        .unwrap_or("");

    let raw_tasks: Vec<String> = if let Some(tasks_val) = kwargs.get("tasks") {
        value_to_string_list(tasks_val)
    } else if let Some(task_val) = kwargs.get("task").and_then(Value::as_str) {
        task_val.split_whitespace().map(String::from).collect()
    } else {
        vec!["assemble".to_string()]
    };

    for t in raw_tasks {
        let composed = compose_gradle_task(&t, flavor, build_type);
        args.push(composed);
    }

    // Properties (-Pkey=val) in deterministic sorted order (BTreeMap)
    if let Some(Value::Map(props)) = kwargs.get("properties") {
        for (k, v) in props {
            args.push(format!("-P{k}={}", v.to_display_string()));
        }
    }

    // System properties (-Dkey=val) in deterministic sorted order (BTreeMap)
    if let Some(Value::Map(sys_props)) = kwargs.get("system_properties") {
        for (k, v) in sys_props {
            args.push(format!("-D{k}={}", v.to_display_string()));
        }
    }

    // Extra flags
    if let Some(flags) = kwargs.get("flags") {
        append_xcargs(Some(flags), &mut args);
    }

    Ok(CompiledCommand {
        program,
        args,
        export_args: Vec::new(),
    })
}

fn compose_gradle_task(task: &str, flavor: &str, build_type: &str) -> String {
    if task == "clean" {
        return task.to_string();
    }
    let mut out = task.to_string();
    if !flavor.is_empty() {
        out.push_str(&capitalize_first(flavor));
    }
    if !build_type.is_empty() {
        out.push_str(&capitalize_first(build_type));
    }
    out
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(s.len());
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

fn format_simulator_destination(device: &str) -> String {
    if device.contains('=') {
        return device.to_string();
    }
    // Support `"iPhone 15 (17.5)"` -> `platform=iOS Simulator,name=iPhone 15,OS=17.5`
    if let Some((name, rest)) = device.split_once(" (") {
        if let Some(os) = rest.strip_suffix(')') {
            return format!(
                "platform=iOS Simulator,name={},OS={}",
                name.trim(),
                os.trim()
            );
        }
    }
    format!("platform=iOS Simulator,name={device}")
}

fn value_to_string_list(val: &Value) -> Vec<String> {
    match val {
        Value::Array(items) => items.iter().map(Value::to_display_string).collect(),
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        other => {
            let s = other.to_display_string();
            if s.is_empty() {
                Vec::new()
            } else {
                vec![s]
            }
        }
    }
}

fn append_xcargs(val: Option<&Value>, out: &mut Vec<String>) {
    let Some(v) = val else {
        return;
    };
    match v {
        Value::Array(items) => {
            for item in items {
                out.push(item.to_display_string());
            }
        }
        Value::String(s) => {
            for tok in split_shell_words(s) {
                out.push(tok);
            }
        }
        _ => {}
    }
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    for ch in input.chars() {
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if ch == '"' && !in_sq {
            in_dq = !in_dq;
        } else if ch.is_whitespace() && !in_sq && !in_dq {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn shell_quote_if_needed(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '$' | '`'))
    {
        format!("'{}'", arg.replace('\'', "'\\''"))
    } else {
        arg.to_string()
    }
}

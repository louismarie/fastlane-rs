use crate::api::{
    AppStoreConnectClient, AppStoreConnectJwtConfig, GooglePlayClient, PlayTrackRelease,
    PlayUploadParams, TestFlightUploadParams,
};
use crate::ast::{
    Appfile, CallExpr, Deliverfile, Expr, Fastfile, Gymfile, HookBlock, LaneDef, Matchfile, Stmt,
    StringPart, Value,
};
use crate::build_cmd::{compile_gradle_command, compile_gym_command, compile_scan_command};
use crate::error::FastlaneError;
use crate::gradle::{bump_gradle, VersionCodeUpdate};
use crate::parser::parse_fastfile;
use crate::plist::{bump_plist, BuildNumberUpdate, VersionBumpKind, VersionUpdate};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanePlan {
    pub platform: String,
    pub lane: String,
    pub steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaneSummary {
    pub platform: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub is_private: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StepPhase {
    BeforeAll,
    BeforeEach,
    Lane(String),
    AfterEach,
    AfterAll,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Planned,
    Executed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceStep {
    pub phase: StepPhase,
    pub action: String,
    pub canonical_action: String,
    pub positional: Vec<Value>,
    pub kwargs: BTreeMap<String, Value>,
    pub status: StepStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionTrace {
    pub platform: String,
    pub lane: String,
    pub dry_run: bool,
    pub succeeded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub error_handler_ran: bool,
    pub steps: Vec<TraceStep>,
    pub lane_context: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default)]
pub struct ExecutionConfig {
    pub dry_run: bool,
    pub env: BTreeMap<String, String>,
    pub options: BTreeMap<String, Value>,
    pub work_dir: Option<PathBuf>,
    pub appfile: Option<Appfile>,
    pub matchfile: Option<Matchfile>,
    pub deliverfile: Option<Deliverfile>,
    pub gymfile: Option<Gymfile>,
    pub asc_base_url: Option<String>,
    pub gplay_base_url: Option<String>,
}

pub fn canonical_action_name(action: &str) -> &str {
    match action {
        "gym" => "build_app",
        "pilot" => "upload_to_testflight",
        "supply" => "upload_to_play_store",
        "deliver" => "upload_to_app_store",
        "scan" => "run_tests",
        "match" => "sync_code_signing",
        "cert" => "get_certificates",
        "sigh" => "get_provisioning_profile",
        "snapshot" => "capture_ios_screenshots",
        "screengrab" => "capture_android_screenshots",
        other => other,
    }
}

pub fn list_lanes(fastfile: &Fastfile) -> Vec<LaneSummary> {
    let mut out = Vec::new();
    for name in &fastfile.lane_order {
        if let Some(lane) = fastfile.lanes.get(name) {
            out.push(LaneSummary {
                platform: None,
                name: lane.name.clone(),
                description: lane.description.clone(),
                is_private: lane.is_private,
            });
        }
    }
    for pname in &fastfile.platform_order {
        if let Some(pblock) = fastfile.platforms.get(pname) {
            for lname in &pblock.lane_order {
                if let Some(lane) = pblock.lanes.get(lname) {
                    out.push(LaneSummary {
                        platform: Some(pblock.name.clone()),
                        name: lane.name.clone(),
                        description: lane.description.clone(),
                        is_private: lane.is_private,
                    });
                }
            }
        }
    }
    out
}

pub fn plan_lane(
    fastfile_src: &str,
    platform: &str,
    lane: &str,
) -> Result<LanePlan, FastlaneError> {
    let ff = parse_fastfile(fastfile_src)?;
    let cfg = ExecutionConfig {
        dry_run: true,
        ..ExecutionConfig::default()
    };
    let trace = execute_fastfile(&ff, Some(platform), lane, &cfg)?;
    let steps = trace.steps.into_iter().map(|s| s.action).collect();
    Ok(LanePlan {
        platform: trace.platform,
        lane: trace.lane,
        steps,
    })
}

pub fn execute_fastfile(
    fastfile: &Fastfile,
    platform_arg: Option<&str>,
    lane_name: &str,
    config: &ExecutionConfig,
) -> Result<ExecutionTrace, FastlaneError> {
    let resolved_platform = platform_arg
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| fastfile.default_platform.clone())
        .unwrap_or_else(|| "default".to_string());

    let entry_lane = lookup_lane(fastfile, &resolved_platform, lane_name).ok_or_else(|| {
        FastlaneError::LaneNotFound {
            platform: resolved_platform.clone(),
            lane: lane_name.to_string(),
        }
    })?;

    if entry_lane.is_private {
        return Err(FastlaneError::PrivateLaneDirectInvocation {
            platform: resolved_platform,
            lane: lane_name.to_string(),
        });
    }

    let mut runner = Runner {
        fastfile,
        platform: resolved_platform.clone(),
        config,
        env: config.env.clone(),
        lane_context: BTreeMap::new(),
        steps: Vec::new(),
        call_stack: Vec::new(),
    };

    runner.lane_context.insert(
        "PLATFORM_NAME".to_string(),
        Value::String(resolved_platform.clone()),
    );
    runner.lane_context.insert(
        "LANE_NAME".to_string(),
        Value::String(lane_name.to_string()),
    );

    let mut run_error: Option<String> = None;

    // 1. before_all (top-level then platform-level)
    if let Some(ref hook) = fastfile.before_all {
        if let Err(err) =
            runner.run_hook(hook, StepPhase::BeforeAll, lane_name, &config.options, None)
        {
            run_error = Some(err.to_string());
        }
    }
    if run_error.is_none() {
        if let Some(pblock) = fastfile.platforms.get(&resolved_platform) {
            if let Some(ref hook) = pblock.before_all {
                if let Err(err) =
                    runner.run_hook(hook, StepPhase::BeforeAll, lane_name, &config.options, None)
                {
                    run_error = Some(err.to_string());
                }
            }
        }
    }

    // 2. Main lane
    if run_error.is_none() {
        if let Err(err) = runner.run_lane(entry_lane, &config.options) {
            run_error = Some(err.to_string());
        }
    }

    // 3. after_all (only on success) OR error handler (on failure)
    let mut error_handler_ran = false;
    if let Some(ref err_msg) = run_error {
        if let Some(pblock) = fastfile.platforms.get(&resolved_platform) {
            if let Some(ref hook) = pblock.error {
                error_handler_ran = true;
                let _ = runner.run_hook(
                    hook,
                    StepPhase::Error,
                    lane_name,
                    &config.options,
                    Some(err_msg),
                );
            }
        }
        if !error_handler_ran {
            if let Some(ref hook) = fastfile.error {
                error_handler_ran = true;
                let _ = runner.run_hook(
                    hook,
                    StepPhase::Error,
                    lane_name,
                    &config.options,
                    Some(err_msg),
                );
            }
        }
    } else {
        if let Some(pblock) = fastfile.platforms.get(&resolved_platform) {
            if let Some(ref hook) = pblock.after_all {
                if let Err(err) =
                    runner.run_hook(hook, StepPhase::AfterAll, lane_name, &config.options, None)
                {
                    run_error = Some(err.to_string());
                }
            }
        }
        if run_error.is_none() {
            if let Some(ref hook) = fastfile.after_all {
                if let Err(err) =
                    runner.run_hook(hook, StepPhase::AfterAll, lane_name, &config.options, None)
                {
                    run_error = Some(err.to_string());
                }
            }
        }
    }

    Ok(ExecutionTrace {
        platform: resolved_platform,
        lane: lane_name.to_string(),
        dry_run: config.dry_run,
        succeeded: run_error.is_none(),
        error: run_error,
        error_handler_ran,
        steps: runner.steps,
        lane_context: runner.lane_context,
    })
}

fn lookup_lane<'a>(fastfile: &'a Fastfile, platform: &str, lane_name: &str) -> Option<&'a LaneDef> {
    if let Some(pblock) = fastfile.platforms.get(platform) {
        if let Some(lane) = pblock.lanes.get(lane_name) {
            return Some(lane);
        }
    }
    fastfile.lanes.get(lane_name)
}

struct Runner<'a> {
    fastfile: &'a Fastfile,
    platform: String,
    config: &'a ExecutionConfig,
    env: BTreeMap<String, String>,
    lane_context: BTreeMap<String, Value>,
    steps: Vec<TraceStep>,
    call_stack: Vec<String>,
}

impl<'a> Runner<'a> {
    fn run_hook(
        &mut self,
        hook: &HookBlock,
        phase: StepPhase,
        lane_name: &str,
        options: &BTreeMap<String, Value>,
        exception: Option<&str>,
    ) -> Result<(), FastlaneError> {
        let mut locals = BTreeMap::new();
        if let Some(p0) = hook.params.first() {
            locals.insert(p0.clone(), Value::String(lane_name.to_string()));
        }
        if let Some(exc) = exception {
            if let Some(p1) = hook.params.get(1) {
                locals.insert(p1.clone(), Value::String(exc.to_string()));
            }
            if let Some(p2) = hook.params.get(2) {
                locals.insert(p2.clone(), Value::Map(options.clone()));
            }
        } else if let Some(p1) = hook.params.get(1) {
            locals.insert(p1.clone(), Value::Map(options.clone()));
        }
        self.exec_stmts(&hook.body, &phase, &mut locals)
    }

    fn run_lane(
        &mut self,
        lane: &LaneDef,
        options: &BTreeMap<String, Value>,
    ) -> Result<(), FastlaneError> {
        if self.call_stack.iter().any(|l| l == &lane.name) {
            let mut stack = self.call_stack.clone();
            stack.push(lane.name.clone());
            return Err(FastlaneError::CyclicLaneCall { stack });
        }
        self.call_stack.push(lane.name.clone());

        let mut locals = BTreeMap::new();
        if let Some(opt_param) = lane.params.first() {
            locals.insert(opt_param.clone(), Value::Map(options.clone()));
        } else {
            locals.insert("options".to_string(), Value::Map(options.clone()));
        }

        // Execute `before_each` hooks (top-level then platform-level) before every lane
        if let Some(ref hook) = self.fastfile.before_each {
            if let Err(err) = self.run_hook(hook, StepPhase::BeforeEach, &lane.name, options, None)
            {
                self.call_stack.pop();
                return Err(err);
            }
        }
        if let Some(pblock) = self.fastfile.platforms.get(&self.platform) {
            if let Some(ref hook) = pblock.before_each {
                if let Err(err) =
                    self.run_hook(hook, StepPhase::BeforeEach, &lane.name, options, None)
                {
                    self.call_stack.pop();
                    return Err(err);
                }
            }
        }

        let phase = StepPhase::Lane(lane.name.clone());
        let res = self.exec_stmts(&lane.body, &phase, &mut locals);

        // Execute `after_each` hooks (platform-level then top-level) on lane success
        if res.is_ok() {
            if let Some(pblock) = self.fastfile.platforms.get(&self.platform) {
                if let Some(ref hook) = pblock.after_each {
                    if let Err(err) =
                        self.run_hook(hook, StepPhase::AfterEach, &lane.name, options, None)
                    {
                        self.call_stack.pop();
                        return Err(err);
                    }
                }
            }
            if let Some(ref hook) = self.fastfile.after_each {
                if let Err(err) =
                    self.run_hook(hook, StepPhase::AfterEach, &lane.name, options, None)
                {
                    self.call_stack.pop();
                    return Err(err);
                }
            }
        }

        self.call_stack.pop();
        res
    }

    fn exec_stmts(
        &mut self,
        stmts: &[Stmt],
        phase: &StepPhase,
        locals: &mut BTreeMap<String, Value>,
    ) -> Result<(), FastlaneError> {
        for stmt in stmts {
            match stmt {
                Stmt::Assign { name, value, .. } => {
                    let evaluated = self.eval_expr(value, phase, locals)?;
                    locals.insert(name.clone(), evaluated);
                }
                Stmt::EnvAssign { key, value, .. } => {
                    let evaluated = self.eval_expr(value, phase, locals)?;
                    self.env.insert(key.clone(), evaluated.to_display_string());
                }
                Stmt::LaneContextAssign { key, value, .. } => {
                    let k = self.eval_expr(key, phase, locals)?.to_display_string();
                    let evaluated = self.eval_expr(value, phase, locals)?;
                    self.lane_context.insert(k, evaluated);
                }
                Stmt::Raise { message, .. } => {
                    let msg = self.eval_expr(message, phase, locals)?.to_display_string();
                    self.steps.push(TraceStep {
                        phase: phase.clone(),
                        action: "raise".to_string(),
                        canonical_action: "raise".to_string(),
                        positional: vec![Value::String(msg.clone())],
                        kwargs: BTreeMap::new(),
                        status: StepStatus::Failed,
                        detail: Some(msg.clone()),
                    });
                    return Err(FastlaneError::ActionFailed {
                        action: "raise".to_string(),
                        message: msg,
                    });
                }
                Stmt::If {
                    condition,
                    then_body,
                    else_body,
                    negated,
                    ..
                } => {
                    let cond_val = self.eval_expr(condition, phase, locals)?.is_truthy();
                    let take_then = if *negated { !cond_val } else { cond_val };
                    if take_then {
                        self.exec_stmts(then_body, phase, locals)?;
                    } else {
                        self.exec_stmts(else_body, phase, locals)?;
                    }
                }
                Stmt::Call(call) => {
                    let _ = self.exec_call(call, phase, locals)?;
                }
            }
        }
        Ok(())
    }

    fn exec_call(
        &mut self,
        call: &CallExpr,
        phase: &StepPhase,
        locals: &mut BTreeMap<String, Value>,
    ) -> Result<Value, FastlaneError> {
        let mut positional = Vec::with_capacity(call.positional.len());
        for arg in &call.positional {
            positional.push(self.eval_expr(arg, phase, locals)?);
        }
        let mut kwargs = BTreeMap::new();
        for (k, v) in &call.kwargs {
            kwargs.insert(k.clone(), self.eval_expr(v, phase, locals)?);
        }

        // Handle UI.user_error! / UI.crash!
        if let Some(ref recv) = call.receiver {
            let full_name = format!("{recv}.{}", call.name);
            if recv == "UI" && (call.name == "user_error!" || call.name == "crash!") {
                let msg = positional
                    .first()
                    .map(Value::to_display_string)
                    .unwrap_or_else(|| "user error".to_string());
                self.steps.push(TraceStep {
                    phase: phase.clone(),
                    action: full_name.clone(),
                    canonical_action: full_name.clone(),
                    positional,
                    kwargs,
                    status: StepStatus::Failed,
                    detail: Some(msg.clone()),
                });
                return Err(FastlaneError::ActionFailed {
                    action: full_name,
                    message: msg,
                });
            }
            let detail = positional.first().map(Value::to_display_string);
            self.steps.push(TraceStep {
                phase: phase.clone(),
                action: full_name.clone(),
                canonical_action: full_name,
                positional,
                kwargs,
                status: if self.config.dry_run {
                    StepStatus::Planned
                } else {
                    StepStatus::Executed
                },
                detail,
            });
            return Ok(Value::Null);
        }

        // Check lane-to-lane call (including private_lane!)
        if let Some(target_lane) = lookup_lane(self.fastfile, &self.platform, &call.name) {
            let mut sub_opts = kwargs;
            if let Some(Value::Map(m)) = positional.first() {
                for (k, v) in m {
                    sub_opts.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
            self.run_lane(target_lane, &sub_opts)?;
            return Ok(Value::Null);
        }

        let canonical = canonical_action_name(&call.name).to_string();

        // Merge Matchfile defaults when calling `match` / `sync_code_signing`
        if canonical == "sync_code_signing" {
            if let Some(ref mf) = self.config.matchfile {
                if let Some(ref url) = mf.git_url {
                    kwargs
                        .entry("git_url".to_string())
                        .or_insert_with(|| Value::String(url.clone()));
                }
                if let Some(ref ty) = mf.match_type {
                    kwargs
                        .entry("type".to_string())
                        .or_insert_with(|| Value::String(ty.clone()));
                }
                if let Some(ro) = mf.readonly {
                    kwargs
                        .entry("readonly".to_string())
                        .or_insert(Value::Bool(ro));
                }
                if !mf.app_identifier.is_empty() {
                    kwargs
                        .entry("app_identifier".to_string())
                        .or_insert_with(|| {
                            Value::Array(
                                mf.app_identifier
                                    .iter()
                                    .cloned()
                                    .map(Value::String)
                                    .collect(),
                            )
                        });
                }
            }
        }

        // Merge Gymfile defaults when calling `gym` / `build_app`
        if canonical == "build_app" {
            if let Some(ref gf) = self.config.gymfile {
                if let Some(ref s) = gf.scheme {
                    kwargs
                        .entry("scheme".to_string())
                        .or_insert_with(|| Value::String(s.clone()));
                }
                if let Some(ref ws) = gf.workspace {
                    kwargs
                        .entry("workspace".to_string())
                        .or_insert_with(|| Value::String(ws.clone()));
                }
                if let Some(ref proj) = gf.project {
                    kwargs
                        .entry("project".to_string())
                        .or_insert_with(|| Value::String(proj.clone()));
                }
                if let Some(ref cfg_name) = gf.configuration {
                    kwargs
                        .entry("configuration".to_string())
                        .or_insert_with(|| Value::String(cfg_name.clone()));
                }
                if let Some(ref em) = gf.export_method {
                    kwargs
                        .entry("export_method".to_string())
                        .or_insert_with(|| Value::String(em.clone()));
                }
                if let Some(ref out_dir) = gf.output_directory {
                    kwargs
                        .entry("output_directory".to_string())
                        .or_insert_with(|| Value::String(out_dir.clone()));
                }
                if let Some(ref out_name) = gf.output_name {
                    kwargs
                        .entry("output_name".to_string())
                        .or_insert_with(|| Value::String(out_name.clone()));
                }
                if let Some(clean) = gf.clean {
                    kwargs
                        .entry("clean".to_string())
                        .or_insert(Value::Bool(clean));
                }
                if let Some(ref eo) = gf.export_options {
                    kwargs
                        .entry("export_options".to_string())
                        .or_insert_with(|| eo.clone());
                }
            }
        }

        // Merge Deliverfile defaults when calling `deliver` / `upload_to_app_store`
        if canonical == "upload_to_app_store" {
            if let Some(ref df) = self.config.deliverfile {
                if let Some(ref u) = df.username {
                    kwargs
                        .entry("username".to_string())
                        .or_insert_with(|| Value::String(u.clone()));
                }
                if let Some(ref id) = df.app_identifier {
                    kwargs
                        .entry("app_identifier".to_string())
                        .or_insert_with(|| Value::String(id.clone()));
                }
                if let Some(ref ver) = df.app_version {
                    kwargs
                        .entry("app_version".to_string())
                        .or_insert_with(|| Value::String(ver.clone()));
                }
                if let Some(ref ipa) = df.ipa {
                    kwargs
                        .entry("ipa".to_string())
                        .or_insert_with(|| Value::String(ipa.clone()));
                }
                if let Some(ref mp) = df.metadata_path {
                    kwargs
                        .entry("metadata_path".to_string())
                        .or_insert_with(|| Value::String(mp.clone()));
                }
                if let Some(sub) = df.submit_for_review {
                    kwargs
                        .entry("submit_for_review".to_string())
                        .or_insert(Value::Bool(sub));
                }
                if let Some(auto) = df.automatic_release {
                    kwargs
                        .entry("automatic_release".to_string())
                        .or_insert(Value::Bool(auto));
                }
                if let Some(skip_sc) = df.skip_screenshots {
                    kwargs
                        .entry("skip_screenshots".to_string())
                        .or_insert(Value::Bool(skip_sc));
                }
                if let Some(skip_md) = df.skip_metadata {
                    kwargs
                        .entry("skip_metadata".to_string())
                        .or_insert(Value::Bool(skip_md));
                }
            }
        }

        // Merge Appfile defaults (respecting for_lane > for_platform > top-level precedence)
        if let Some(ref af) = self.config.appfile {
            let current_lane = self
                .lane_context
                .get("LANE_NAME")
                .and_then(Value::as_str)
                .unwrap_or("");
            let resolve_appfile_str = |key: &str, base: Option<&String>| -> Option<String> {
                if let Some(lane_map) = af.for_lane.get(current_lane) {
                    if let Some(v) = lane_map.get(key) {
                        return Some(v.to_display_string());
                    }
                }
                if let Some(plat_map) = af.for_platform.get(&self.platform) {
                    if let Some(v) = plat_map.get(key) {
                        return Some(v.to_display_string());
                    }
                }
                base.cloned()
            };

            if canonical == "upload_to_testflight" || canonical == "upload_to_app_store" {
                if let Some(id) = resolve_appfile_str("app_identifier", af.app_identifier.as_ref())
                {
                    kwargs
                        .entry("app_identifier".to_string())
                        .or_insert(Value::String(id));
                }
            }
            if canonical == "upload_to_play_store" {
                if let Some(pkg) = resolve_appfile_str("package_name", af.package_name.as_ref()) {
                    kwargs
                        .entry("package_name".to_string())
                        .or_insert(Value::String(pkg));
                }
                if let Some(jk) = resolve_appfile_str("json_key_file", af.json_key_file.as_ref()) {
                    kwargs
                        .entry("json_key".to_string())
                        .or_insert(Value::String(jk));
                }
            }
        }

        let mut return_value = Value::Null;
        let mut detail = None;
        let status = if self.config.dry_run {
            StepStatus::Planned
        } else {
            StepStatus::Executed
        };

        // Built-in side-effecting / context-updating actions
        match canonical.as_str() {
            "increment_build_number" => {
                let explicit = kwargs.get("build_number").map(Value::to_display_string);
                if !self.config.dry_run {
                    if let Some(plist_rel) = kwargs.get("plist_path").and_then(Value::as_str) {
                        let path = self.resolve_path(plist_rel);
                        let content = fs::read_to_string(&path)?;
                        let update = match explicit.clone() {
                            Some(v) => BuildNumberUpdate::Set(v),
                            None => BuildNumberUpdate::Increment,
                        };
                        let res = bump_plist(&content, Some(update), None)?;
                        fs::write(&path, &res.content)?;
                        if let Some(new_bn) = res.new_build_number {
                            self.lane_context
                                .insert("BUILD_NUMBER".to_string(), Value::String(new_bn.clone()));
                            detail = Some(format!("bumped Info.plist CFBundleVersion -> {new_bn}"));
                            return_value = Value::String(new_bn);
                        }
                    }
                } else if let Some(v) = explicit {
                    self.lane_context
                        .insert("BUILD_NUMBER".to_string(), Value::String(v.clone()));
                    detail = Some(format!("planned build_number={v}"));
                    return_value = Value::String(v);
                }
            }
            "increment_version_number" => {
                let explicit = kwargs.get("version_number").map(Value::to_display_string);
                let bump_type = kwargs
                    .get("bump_type")
                    .and_then(Value::as_str)
                    .unwrap_or("patch");
                if !self.config.dry_run {
                    if let Some(plist_rel) = kwargs.get("plist_path").and_then(Value::as_str) {
                        let path = self.resolve_path(plist_rel);
                        let content = fs::read_to_string(&path)?;
                        let update = match explicit.clone() {
                            Some(v) => VersionUpdate::Set(v),
                            None => VersionUpdate::Bump(match bump_type {
                                "major" => VersionBumpKind::Major,
                                "minor" => VersionBumpKind::Minor,
                                _ => VersionBumpKind::Patch,
                            }),
                        };
                        let res = bump_plist(&content, None, Some(update))?;
                        fs::write(&path, &res.content)?;
                        if let Some(new_v) = res.new_version {
                            self.lane_context
                                .insert("VERSION_NUMBER".to_string(), Value::String(new_v.clone()));
                            detail = Some(format!(
                                "bumped Info.plist CFBundleShortVersionString -> {new_v}"
                            ));
                            return_value = Value::String(new_v);
                        }
                    }
                } else if let Some(v) = explicit {
                    self.lane_context
                        .insert("VERSION_NUMBER".to_string(), Value::String(v.clone()));
                    detail = Some(format!("planned version_number={v}"));
                    return_value = Value::String(v);
                }
            }
            "increment_version_code" => {
                let explicit = kwargs.get("version_code").and_then(Value::as_i64);
                if !self.config.dry_run {
                    if let Some(gradle_rel) = kwargs
                        .get("gradle_file_path")
                        .or_else(|| kwargs.get("path"))
                        .and_then(Value::as_str)
                    {
                        let path = self.resolve_path(gradle_rel);
                        let content = fs::read_to_string(&path)?;
                        let update = match explicit {
                            Some(v) if v >= 0 => VersionCodeUpdate::Set(v as u64),
                            _ => VersionCodeUpdate::Increment,
                        };
                        let res = bump_gradle(&content, Some(update), None)?;
                        fs::write(&path, &res.content)?;
                        if let Some(new_vc) = res.new_version_code {
                            self.lane_context.insert(
                                "ANDROID_VERSION_CODE".to_string(),
                                Value::Int(new_vc as i64),
                            );
                            detail = Some(format!("bumped gradle versionCode -> {new_vc}"));
                            return_value = Value::Int(new_vc as i64);
                        }
                    }
                }
            }
            "upload_to_testflight" => {
                if !self.config.dry_run {
                    if let Some(ref base_url) = self.config.asc_base_url {
                        let jwt_cfg = AppStoreConnectJwtConfig {
                            key_id: self
                                .env
                                .get("ASC_KEY_ID")
                                .cloned()
                                .unwrap_or_else(|| "TESTKEY123".to_string()),
                            issuer_id: self.env.get("ASC_ISSUER_ID").cloned().unwrap_or_else(
                                || "00000000-0000-0000-0000-000000000001".to_string(),
                            ),
                            issued_at: 1_700_000_000,
                            ttl_seconds: 600,
                            scope: Vec::new(),
                        };
                        let token = if let Some(p8_pem) = self.env.get("ASC_PRIVATE_KEY_PEM") {
                            jwt_cfg.sign_es256_pem(p8_pem)?
                        } else {
                            jwt_cfg.build_deterministic_token(b"fastlane-rs-mock-key")?
                        };
                        let client = AppStoreConnectClient::new(base_url.clone(), token);
                        let bundle_id = kwargs
                            .get("app_identifier")
                            .map(Value::to_display_string)
                            .unwrap_or_else(|| "com.example.app".to_string());
                        let build_version = kwargs
                            .get("build_number")
                            .or_else(|| self.lane_context.get("BUILD_NUMBER"))
                            .map(Value::to_display_string)
                            .unwrap_or_else(|| "1".to_string());
                        let beta_group_id = kwargs.get("groups").and_then(|v| match v {
                            Value::Array(arr) => arr.first().map(Value::to_display_string),
                            other => Some(other.to_display_string()),
                        });
                        let whats_new = kwargs.get("changelog").map(Value::to_display_string);
                        let submit_for_review = kwargs
                            .get("distribute_external")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let wf = client.run_testflight_workflow(&TestFlightUploadParams {
                            bundle_id,
                            build_version,
                            beta_group_id,
                            whats_new,
                            submit_for_review,
                        })?;
                        detail = Some(format!(
                            "uploaded to TestFlight app_id={} build_id={} ({} HTTP calls)",
                            wf.app_id,
                            wf.build_id,
                            wf.responses.len()
                        ));
                    }
                }
            }
            "upload_to_play_store" => {
                if !self.config.dry_run {
                    if let Some(ref base_url) = self.config.gplay_base_url {
                        let token = self
                            .env
                            .get("GPLAY_ACCESS_TOKEN")
                            .cloned()
                            .unwrap_or_else(|| "ya29.mock-access-token".to_string());
                        let client = GooglePlayClient::new(base_url.clone(), token);
                        let package_name = kwargs
                            .get("package_name")
                            .map(Value::to_display_string)
                            .unwrap_or_else(|| "com.example.android".to_string());
                        let track = kwargs
                            .get("track")
                            .map(Value::to_display_string)
                            .unwrap_or_else(|| "production".to_string());
                        let artifact_path = kwargs
                            .get("aab")
                            .or_else(|| kwargs.get("apk"))
                            .map(Value::to_display_string)
                            .unwrap_or_else(|| {
                                "app/build/outputs/bundle/release/app-release.aab".to_string()
                            });
                        let release_status = kwargs
                            .get("release_status")
                            .map(Value::to_display_string)
                            .unwrap_or_else(|| "completed".to_string());
                        let rollout = kwargs.get("rollout").map(Value::to_display_string);
                        let release_name = kwargs
                            .get("version_name")
                            .map(Value::to_display_string)
                            .unwrap_or_else(|| "release".to_string());
                        let mut version_codes = Vec::new();
                        if let Some(vc) = kwargs
                            .get("version_code")
                            .or_else(|| self.lane_context.get("ANDROID_VERSION_CODE"))
                        {
                            version_codes.push(vc.to_display_string());
                        }
                        let mut release_notes = BTreeMap::new();
                        if let Some(changelog) = kwargs.get("changelog") {
                            release_notes
                                .insert("en-US".to_string(), changelog.to_display_string());
                        }
                        let wf = client.run_play_release_workflow(&PlayUploadParams {
                            package_name,
                            track,
                            artifact_path,
                            release: PlayTrackRelease {
                                name: release_name,
                                status: release_status,
                                version_codes,
                                release_notes,
                                rollout_fraction: rollout,
                                in_app_update_priority: kwargs
                                    .get("in_app_update_priority")
                                    .and_then(Value::as_i64)
                                    .and_then(|v| u8::try_from(v).ok()),
                            },
                        })?;
                        detail = Some(format!(
                            "uploaded to Google Play edit_id={} ({} HTTP calls)",
                            wf.edit_id,
                            wf.responses.len()
                        ));
                    }
                }
            }
            "build_app" => {
                if let Ok(cmd) = compile_gym_command(&kwargs) {
                    let out_dir = kwargs
                        .get("output_directory")
                        .and_then(Value::as_str)
                        .unwrap_or(".");
                    let out_name = kwargs
                        .get("output_name")
                        .or_else(|| kwargs.get("scheme"))
                        .and_then(Value::as_str)
                        .unwrap_or("App");
                    let ipa_name = if out_name.ends_with(".ipa") {
                        out_name.to_string()
                    } else {
                        format!("{out_name}.ipa")
                    };
                    let ipa_path = format!("{out_dir}/{ipa_name}");
                    let dsym_path = format!(
                        "{out_dir}/{}.app.dSYM.zip",
                        out_name.trim_end_matches(".ipa")
                    );
                    self.lane_context
                        .insert("IPA_OUTPUT_PATH".to_string(), Value::String(ipa_path));
                    self.lane_context
                        .insert("DSYM_OUTPUT_PATH".to_string(), Value::String(dsym_path));
                    self.lane_context.insert(
                        "GYM_COMMAND".to_string(),
                        Value::String(cmd.to_display_command()),
                    );
                }
            }
            "run_tests" => {
                if let Ok(cmd) = compile_scan_command(&kwargs) {
                    self.lane_context.insert(
                        "SCAN_COMMAND".to_string(),
                        Value::String(cmd.to_display_command()),
                    );
                }
            }
            "gradle" => {
                if let Ok(cmd) = compile_gradle_command(&kwargs) {
                    let task = kwargs
                        .get("task")
                        .and_then(Value::as_str)
                        .unwrap_or("assemble");
                    let build_type = kwargs
                        .get("build_type")
                        .and_then(Value::as_str)
                        .unwrap_or("Release")
                        .to_ascii_lowercase();
                    if task.starts_with("bundle") {
                        self.lane_context.insert(
                            "GRADLE_AAB_OUTPUT_PATH".to_string(),
                            Value::String(format!(
                                "app/build/outputs/bundle/{build_type}/app-{build_type}.aab"
                            )),
                        );
                    } else if task.starts_with("assemble") {
                        self.lane_context.insert(
                            "GRADLE_APK_OUTPUT_PATH".to_string(),
                            Value::String(format!(
                                "app/build/outputs/apk/{build_type}/app-{build_type}.apk"
                            )),
                        );
                    }
                    self.lane_context.insert(
                        "GRADLE_COMMAND".to_string(),
                        Value::String(cmd.to_display_command()),
                    );
                }
            }
            "is_ci" => {
                let ci = self.env.get("CI").is_some_and(|v| v == "true" || v == "1");
                return_value = Value::Bool(ci);
            }
            _ => {}
        }

        self.steps.push(TraceStep {
            phase: phase.clone(),
            action: call.name.clone(),
            canonical_action: canonical,
            positional,
            kwargs,
            status,
            detail,
        });

        Ok(return_value)
    }

    fn eval_expr(
        &mut self,
        expr: &Expr,
        phase: &StepPhase,
        locals: &mut BTreeMap<String, Value>,
    ) -> Result<Value, FastlaneError> {
        match expr {
            Expr::String(s) | Expr::Symbol(s) => Ok(Value::String(s.clone())),
            Expr::InterpolatedString(parts) => {
                let mut out = String::new();
                for part in parts {
                    match part {
                        StringPart::Literal(lit) => out.push_str(lit),
                        StringPart::Expr(e) => {
                            let val = self.eval_expr(e, phase, locals)?;
                            out.push_str(&val.to_display_string());
                        }
                    }
                }
                Ok(Value::String(out))
            }
            Expr::Int(n) => Ok(Value::Int(*n)),
            Expr::Bool(b) => Ok(Value::Bool(*b)),
            Expr::Nil => Ok(Value::Null),
            Expr::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.eval_expr(item, phase, locals)?);
                }
                Ok(Value::Array(out))
            }
            Expr::Hash(pairs) => {
                let mut map = BTreeMap::new();
                for (k, v) in pairs {
                    let key = self.eval_expr(k, phase, locals)?.to_display_string();
                    let val = self.eval_expr(v, phase, locals)?;
                    map.insert(key, val);
                }
                Ok(Value::Map(map))
            }
            Expr::EnvVar(key) => Ok(self
                .env
                .get(key)
                .cloned()
                .map(Value::String)
                .unwrap_or(Value::Null)),
            Expr::Index { target, index } => {
                let target_val = self.eval_expr(target, phase, locals)?;
                let idx_val = self.eval_expr(index, phase, locals)?;
                match target_val {
                    Value::Map(map) => {
                        let key = idx_val.to_display_string();
                        Ok(map.get(&key).cloned().unwrap_or(Value::Null))
                    }
                    Value::Array(arr) => {
                        if let Some(i) = idx_val.as_i64() {
                            if i >= 0 {
                                return Ok(arr.get(i as usize).cloned().unwrap_or(Value::Null));
                            }
                        }
                        Ok(Value::Null)
                    }
                    _ => Ok(Value::Null),
                }
            }
            Expr::Ident(name) => {
                if name == "is_ci" || name == "is_ci?" {
                    let ci = self.env.get("CI").is_some_and(|v| v == "true" || v == "1");
                    return Ok(Value::Bool(ci));
                }
                if name == "lane_context" {
                    return Ok(Value::Map(self.lane_context.clone()));
                }
                if let Some(val) = locals.get(name) {
                    return Ok(val.clone());
                }
                Ok(Value::Null)
            }
            Expr::ConstPath { module, name } => {
                if module == "SharedValues" {
                    Ok(Value::String(name.clone()))
                } else {
                    Ok(Value::String(format!("{module}::{name}")))
                }
            }
            Expr::BinaryOr { left, right } => {
                let lv = self.eval_expr(left, phase, locals)?;
                if lv.is_truthy() {
                    Ok(lv)
                } else {
                    self.eval_expr(right, phase, locals)
                }
            }
            Expr::BinaryEq {
                left,
                right,
                negated,
            } => {
                let lv = self.eval_expr(left, phase, locals)?;
                let rv = self.eval_expr(right, phase, locals)?;
                let eq = lv == rv;
                Ok(Value::Bool(if *negated { !eq } else { eq }))
            }
            Expr::Call(call) => self.exec_call(call, phase, locals),
        }
    }

    fn resolve_path(&self, rel: &str) -> PathBuf {
        let p = PathBuf::from(rel);
        if p.is_absolute() {
            p
        } else if let Some(ref wd) = self.config.work_dir {
            wd.join(p)
        } else {
            p
        }
    }
}

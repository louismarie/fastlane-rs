#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use fastlane_rs_core::{
    bump_gradle, bump_plist, execute_fastfile, list_lanes, parse_appfile, parse_fastfile,
    parse_matchfile, BuildNumberUpdate, ExecutionConfig, Value, VersionBumpKind, VersionCodeUpdate,
    VersionUpdate,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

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

    /// Inject environment variable (repeatable, format: KEY=VAL)
    #[arg(long = "env", value_name = "KEY=VAL")]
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
    /// List available platforms, lane descriptions, and lanes in a Fastfile
    Lanes {
        /// Path to Fastfile
        #[arg(long, value_name = "PATH")]
        fastfile: Option<PathBuf>,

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

fn parse_version_update(raw: &str) -> VersionUpdate {
    match raw {
        "patch" => VersionUpdate::Bump(VersionBumpKind::Patch),
        "minor" => VersionUpdate::Bump(VersionBumpKind::Minor),
        "major" => VersionUpdate::Bump(VersionBumpKind::Major),
        other => VersionUpdate::Set(other.to_string()),
    }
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
        Some(Command::Lanes { fastfile, json }) => {
            let path = resolve_fastfile_path(fastfile.as_deref())?;
            let src = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            let parsed = parse_fastfile(&src).map_err(|e| e.to_string())?;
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
        None => {
            let (Some(platform), Some(lane)) = (cli.platform, cli.lane) else {
                println!(
                    "fastlane-rs v{} — run `fastlane-rs --help` for usage.",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            };

            let path = resolve_fastfile_path(cli.fastfile.as_deref())?;
            let src = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            let parsed = parse_fastfile(&src).map_err(|e| e.to_string())?;

            let mut env: BTreeMap<String, String> = std::env::vars().collect();
            for (k, v) in parse_kv_pairs(&cli.envs)? {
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

            let work_dir = path.parent().map(Path::to_path_buf);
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

            let cfg = ExecutionConfig {
                dry_run: cli.dry_run,
                env,
                options,
                work_dir,
                appfile,
                matchfile,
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
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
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
        assert_eq!(cli.envs.len(), 2);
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
}

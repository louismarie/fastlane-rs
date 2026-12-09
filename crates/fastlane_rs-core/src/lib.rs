#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FastlaneError {
    #[error("lane not found: {0}:{1}")]
    LaneNotFound(String, String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanePlan {
    pub platform: String,
    pub lane: String,
    pub steps: Vec<String>,
}

pub fn plan_lane(fastfile: &str, platform: &str, lane: &str) -> Result<LanePlan, FastlaneError> {
    let mut current_platform = String::from("default");
    let mut current_block: Option<String> = None;
    let mut before_all: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut lanes: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();

    for raw in fastfile.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("desc ") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("platform :") {
            current_platform = rest
                .split_whitespace()
                .next()
                .unwrap_or("default")
                .to_string();
            continue;
        }
        if line.starts_with("before_all") {
            current_block = Some("__before_all__".to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix("lane :") {
            let lname = rest.split_whitespace().next().unwrap_or("").to_string();
            current_block = Some(lname);
            continue;
        }
        if line == "end" {
            current_block = None;
            continue;
        }
        if let Some(ref block) = current_block {
            let action = line
                .split(|c: char| c == '(' || c.is_whitespace())
                .next()
                .unwrap_or("")
                .to_string();
            if !action.is_empty() {
                if block == "__before_all__" {
                    before_all
                        .entry(current_platform.clone())
                        .or_default()
                        .push(action);
                } else {
                    lanes
                        .entry((current_platform.clone(), block.clone()))
                        .or_default()
                        .push(action);
                }
            }
        }
    }

    let lane_steps = lanes
        .get(&(platform.to_string(), lane.to_string()))
        .ok_or_else(|| FastlaneError::LaneNotFound(platform.to_string(), lane.to_string()))?;
    let mut steps = before_all.get(platform).cloned().unwrap_or_default();
    steps.extend(lane_steps.iter().cloned());
    Ok(LanePlan {
        platform: platform.to_string(),
        lane: lane.to_string(),
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn plans_before_all_and_lane_steps() {
        let ff = "platform :ios do\n  before_all do\n    ensure_git_status_clean\n  end\n  lane :beta do\n    build_app(scheme: \"App\")\n  end\nend\n";
        let plan = plan_lane(ff, "ios", "beta").expect("plan");
        assert_eq!(plan.steps, vec!["ensure_git_status_clean", "build_app"]);
    }

    proptest! {
        #[test]
        fn parser_never_panics(ff in ".*") {
            let _ = plan_lane(&ff, "ios", "beta");
        }
    }
}

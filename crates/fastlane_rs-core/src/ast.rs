use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<Value>),
    Map(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn is_truthy(&self) -> bool {
        !matches!(self, Value::Null | Value::Bool(false))
    }

    pub fn to_display_string(&self) -> String {
        match self {
            Value::Null => String::new(),
            Value::Bool(b) => b.to_string(),
            Value::Int(n) => n.to_string(),
            Value::String(s) => s.clone(),
            Value::Array(items) => {
                let parts: Vec<String> = items.iter().map(Value::to_display_string).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Map(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.to_display_string()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StringPart {
    Literal(String),
    Expr(Expr),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Expr {
    String(String),
    InterpolatedString(Vec<StringPart>),
    Symbol(String),
    Int(i64),
    Bool(bool),
    Nil,
    Array(Vec<Expr>),
    Hash(Vec<(Expr, Expr)>),
    EnvVar(String),
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    Ident(String),
    ConstPath {
        module: String,
        name: String,
    },
    BinaryOr {
        left: Box<Expr>,
        right: Box<Expr>,
    },
    BinaryEq {
        left: Box<Expr>,
        right: Box<Expr>,
        negated: bool,
    },
    Call(CallExpr),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallExpr {
    pub receiver: Option<String>,
    pub name: String,
    pub positional: Vec<Expr>,
    pub kwargs: BTreeMap<String, Expr>,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Stmt {
    Call(CallExpr),
    Assign {
        name: String,
        value: Expr,
        line: usize,
    },
    EnvAssign {
        key: String,
        value: Expr,
        line: usize,
    },
    LaneContextAssign {
        key: Expr,
        value: Expr,
        line: usize,
    },
    If {
        condition: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        negated: bool,
        line: usize,
    },
    Raise {
        message: Expr,
        line: usize,
    },
    Return {
        value: Option<Expr>,
        line: usize,
    },
    Expr {
        expr: Expr,
        line: usize,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookBlock {
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaneDef {
    pub name: String,
    pub description: Option<String>,
    pub is_private: bool,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformBlock {
    pub name: String,
    pub before_all: Option<HookBlock>,
    pub after_all: Option<HookBlock>,
    pub before_each: Option<HookBlock>,
    pub after_each: Option<HookBlock>,
    pub error: Option<HookBlock>,
    pub lanes: BTreeMap<String, LaneDef>,
    pub lane_order: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Fastfile {
    pub default_platform: Option<String>,
    pub fastlane_version: Option<String>,
    #[serde(default)]
    pub imports: Vec<String>,
    pub top_level_calls: Vec<CallExpr>,
    pub before_all: Option<HookBlock>,
    pub after_all: Option<HookBlock>,
    pub before_each: Option<HookBlock>,
    pub after_each: Option<HookBlock>,
    pub error: Option<HookBlock>,
    pub lanes: BTreeMap<String, LaneDef>,
    pub lane_order: Vec<String>,
    pub platforms: BTreeMap<String, PlatformBlock>,
    pub platform_order: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Appfile {
    pub app_identifier: Option<String>,
    pub apple_id: Option<String>,
    pub itc_team_id: Option<String>,
    pub team_id: Option<String>,
    pub json_key_file: Option<String>,
    pub package_name: Option<String>,
    pub for_platform: BTreeMap<String, BTreeMap<String, Value>>,
    pub for_lane: BTreeMap<String, BTreeMap<String, Value>>,
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Matchfile {
    pub git_url: Option<String>,
    pub storage_mode: Option<String>,
    pub match_type: Option<String>,
    pub app_identifier: Vec<String>,
    pub username: Option<String>,
    pub team_id: Option<String>,
    pub readonly: Option<bool>,
    pub git_branch: Option<String>,
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Deliverfile {
    pub username: Option<String>,
    pub app_identifier: Option<String>,
    pub app_version: Option<String>,
    pub ipa: Option<String>,
    pub pkg: Option<String>,
    pub metadata_path: Option<String>,
    pub screenshots_path: Option<String>,
    pub submit_for_review: Option<bool>,
    pub automatic_release: Option<bool>,
    pub force: Option<bool>,
    pub skip_screenshots: Option<bool>,
    pub skip_metadata: Option<bool>,
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Gymfile {
    pub scheme: Option<String>,
    pub workspace: Option<String>,
    pub project: Option<String>,
    pub configuration: Option<String>,
    pub export_method: Option<String>,
    pub output_directory: Option<String>,
    pub output_name: Option<String>,
    pub clean: Option<bool>,
    pub silent: Option<bool>,
    pub include_bitcode: Option<bool>,
    pub include_symbols: Option<bool>,
    pub xcargs: Option<String>,
    pub export_options: Option<Value>,
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Scanfile {
    pub workspace: Option<String>,
    pub project: Option<String>,
    pub scheme: Option<String>,
    pub device: Option<String>,
    #[serde(default)]
    pub devices: Vec<String>,
    pub configuration: Option<String>,
    pub clean: Option<bool>,
    pub code_coverage: Option<bool>,
    pub output_directory: Option<String>,
    pub output_types: Option<String>,
    pub output_files: Option<String>,
    pub fail_build: Option<bool>,
    pub xcargs: Option<String>,
    #[serde(default)]
    pub only_testing: Vec<String>,
    #[serde(default)]
    pub skip_testing: Vec<String>,
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Supplyfile {
    pub package_name: Option<String>,
    pub json_key: Option<String>,
    pub json_key_data: Option<String>,
    pub track: Option<String>,
    pub rollout: Option<String>,
    pub metadata_path: Option<String>,
    pub aab: Option<String>,
    pub apk: Option<String>,
    pub mapping: Option<String>,
    pub release_status: Option<String>,
    pub in_app_update_priority: Option<i64>,
    pub skip_upload_apk: Option<bool>,
    pub skip_upload_aab: Option<bool>,
    pub skip_upload_metadata: Option<bool>,
    pub skip_upload_images: Option<bool>,
    pub skip_upload_screenshots: Option<bool>,
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Snapfile {
    #[serde(default)]
    pub devices: Vec<String>,
    #[serde(default)]
    pub languages: Vec<String>,
    pub scheme: Option<String>,
    pub workspace: Option<String>,
    pub project: Option<String>,
    pub output_directory: Option<String>,
    pub clear_previous_screenshots: Option<bool>,
    pub override_status_bar: Option<bool>,
    pub concurrent_simulators: Option<bool>,
    pub dark_mode: Option<bool>,
    pub reinstall_app: Option<bool>,
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginSpec {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Pluginfile {
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub plugins: Vec<PluginSpec>,
}

use crate::error::FastlaneError;
use crate::plist::{bump_semver, increment_build_string, BuildNumberUpdate, VersionUpdate};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_OPENSTEP_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ByteSpan {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenStepValue {
    String {
        value: String,
        quoted: bool,
    },
    Data(Vec<u8>),
    Array(Vec<OpenStepNode>),
    Dict {
        entries: Vec<OpenStepEntry>,
        closing_brace_pos: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenStepNode {
    pub value: OpenStepValue,
    pub span: ByteSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenStepEntry {
    pub key: String,
    pub key_span: ByteSpan,
    pub value: OpenStepNode,
    pub entry_end: usize,
}

impl OpenStepNode {
    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            OpenStepValue::String { value, .. } => Some(value.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[OpenStepNode]> {
        match &self.value {
            OpenStepValue::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&[OpenStepEntry]> {
        match &self.value {
            OpenStepValue::Dict { entries, .. } => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn dict_get(&self, key: &str) -> Option<&OpenStepNode> {
        self.as_dict()?
            .iter()
            .find(|e| e.key == key)
            .map(|e| &e.value)
    }

    pub fn dict_get_entry(&self, key: &str) -> Option<&OpenStepEntry> {
        self.as_dict()?.iter().find(|e| e.key == key)
    }
}

/// Parse an OpenStep ASCII property list (`project.pbxproj`) preserving exact byte spans.
pub fn parse_openstep_plist(input: &str) -> Result<OpenStepNode, FastlaneError> {
    let mut parser = OpenStepParser {
        src: input,
        pos: 0,
        depth: 0,
    };
    parser.skip_trivia()?;
    if parser.rest().is_empty() {
        return Err(FastlaneError::PbxprojError {
            message: "empty OpenStep plist input".to_string(),
        });
    }
    let root = parser.parse_value()?;
    parser.skip_trivia()?;
    if !parser.rest().is_empty() {
        return Err(FastlaneError::PbxprojError {
            message: format!(
                "unexpected trailing content in OpenStep plist at byte offset {}",
                parser.pos
            ),
        });
    }
    Ok(root)
}

struct OpenStepParser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> OpenStepParser<'a> {
    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn peek_byte(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn skip_trivia(&mut self) -> Result<(), FastlaneError> {
        loop {
            let r = self.rest();
            let ws_len = r
                .bytes()
                .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .count();
            self.pos = self.pos.saturating_add(ws_len);

            let r2 = self.rest();
            if r2.starts_with("//") {
                if let Some(nl) = r2.find('\n') {
                    self.pos = self.pos.saturating_add(nl + 1);
                } else {
                    self.pos = self.src.len();
                }
                continue;
            }
            if r2.starts_with("/*") {
                let Some(rel_end) = r2.get(2..).and_then(|s| s.find("*/")) else {
                    return Err(FastlaneError::PbxprojError {
                        message: format!(
                            "unterminated block comment starting at byte offset {}",
                            self.pos
                        ),
                    });
                };
                self.pos = self.pos.saturating_add(2 + rel_end + 2);
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<OpenStepNode, FastlaneError> {
        if self.depth >= MAX_OPENSTEP_DEPTH {
            return Err(FastlaneError::PbxprojError {
                message: "maximum OpenStep plist nesting depth exceeded".to_string(),
            });
        }
        self.skip_trivia()?;
        let start = self.pos;
        match self.peek_byte() {
            Some(b'{') => self.parse_dict(),
            Some(b'(') => self.parse_array(),
            Some(b'<') => self.parse_data(),
            Some(b'"') => self.parse_quoted_string(),
            Some(b) if is_bare_char(b) => self.parse_bare_string(),
            Some(other) => Err(FastlaneError::PbxprojError {
                message: format!(
                    "unexpected byte 0x{other:02x} at byte offset {start} in OpenStep plist"
                ),
            }),
            None => Err(FastlaneError::PbxprojError {
                message: format!("unexpected end of input at byte offset {start}"),
            }),
        }
    }

    fn parse_dict(&mut self) -> Result<OpenStepNode, FastlaneError> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume '{'
        self.depth += 1;

        let mut entries = Vec::new();
        let closing_brace_pos;
        loop {
            self.skip_trivia()?;
            if self.peek_byte() == Some(b'}') {
                closing_brace_pos = self.pos;
                self.pos = self.pos.saturating_add(1);
                break;
            }
            if self.rest().is_empty() {
                self.depth = self.depth.saturating_sub(1);
                return Err(FastlaneError::PbxprojError {
                    message: format!("unterminated dictionary starting at byte offset {start}"),
                });
            }

            let key_node = match self.peek_byte() {
                Some(b'"') => self.parse_quoted_string()?,
                Some(b) if is_bare_char(b) => self.parse_bare_string()?,
                _ => {
                    self.depth = self.depth.saturating_sub(1);
                    return Err(FastlaneError::PbxprojError {
                        message: format!("expected dictionary key at byte offset {}", self.pos),
                    });
                }
            };
            let key = key_node.as_str().unwrap_or("").to_string();
            let key_span = key_node.span;

            self.skip_trivia()?;
            if self.peek_byte() != Some(b'=') {
                self.depth = self.depth.saturating_sub(1);
                return Err(FastlaneError::PbxprojError {
                    message: format!(
                        "expected '=' after dictionary key '{key}' at byte offset {}",
                        self.pos
                    ),
                });
            }
            self.pos = self.pos.saturating_add(1); // consume '='

            let val_node = self.parse_value()?;
            self.skip_trivia()?;
            if self.peek_byte() != Some(b';') {
                self.depth = self.depth.saturating_sub(1);
                return Err(FastlaneError::PbxprojError {
                    message: format!(
                        "expected ';' after value for key '{key}' at byte offset {}",
                        self.pos
                    ),
                });
            }
            self.pos = self.pos.saturating_add(1); // consume ';'
            let entry_end = self.pos;

            entries.push(OpenStepEntry {
                key,
                key_span,
                value: val_node,
                entry_end,
            });
        }

        self.depth = self.depth.saturating_sub(1);
        Ok(OpenStepNode {
            value: OpenStepValue::Dict {
                entries,
                closing_brace_pos,
            },
            span: ByteSpan {
                start,
                end: self.pos,
            },
        })
    }

    fn parse_array(&mut self) -> Result<OpenStepNode, FastlaneError> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume '('
        self.depth += 1;

        let mut items = Vec::new();
        loop {
            self.skip_trivia()?;
            if self.peek_byte() == Some(b')') {
                self.pos = self.pos.saturating_add(1);
                break;
            }
            if self.rest().is_empty() {
                self.depth = self.depth.saturating_sub(1);
                return Err(FastlaneError::PbxprojError {
                    message: format!("unterminated array starting at byte offset {start}"),
                });
            }
            let item = self.parse_value()?;
            items.push(item);

            self.skip_trivia()?;
            if self.peek_byte() == Some(b',') {
                self.pos = self.pos.saturating_add(1);
            } else if self.peek_byte() == Some(b')') {
                self.pos = self.pos.saturating_add(1);
                break;
            } else {
                self.depth = self.depth.saturating_sub(1);
                return Err(FastlaneError::PbxprojError {
                    message: format!("expected ',' or ')' in array at byte offset {}", self.pos),
                });
            }
        }

        self.depth = self.depth.saturating_sub(1);
        Ok(OpenStepNode {
            value: OpenStepValue::Array(items),
            span: ByteSpan {
                start,
                end: self.pos,
            },
        })
    }

    fn parse_data(&mut self) -> Result<OpenStepNode, FastlaneError> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume '<'
        let rest = self.rest();
        let Some(rel_end) = rest.find('>') else {
            return Err(FastlaneError::PbxprojError {
                message: format!("unterminated <...> data literal at byte offset {start}"),
            });
        };
        let inner = rest.get(..rel_end).unwrap_or("");
        let hex_only: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if !hex_only.len().is_multiple_of(2) {
            return Err(FastlaneError::PbxprojError {
                message: format!("odd hex length in data literal at byte offset {start}"),
            });
        }
        let mut bytes = Vec::with_capacity(hex_only.len() / 2);
        let raw = hex_only.as_bytes();
        let mut i = 0;
        while i < raw.len() {
            let hi = decode_hex(raw.get(i).copied().unwrap_or(0))?;
            let lo = decode_hex(raw.get(i + 1).copied().unwrap_or(0))?;
            bytes.push((hi << 4) | lo);
            i += 2;
        }
        self.pos = self.pos.saturating_add(rel_end + 1);
        Ok(OpenStepNode {
            value: OpenStepValue::Data(bytes),
            span: ByteSpan {
                start,
                end: self.pos,
            },
        })
    }

    fn parse_quoted_string(&mut self) -> Result<OpenStepNode, FastlaneError> {
        let start = self.pos;
        self.pos = self.pos.saturating_add(1); // consume '"'
        let mut out = String::new();

        while let Some(ch) = self.rest().chars().next() {
            self.pos = self.pos.saturating_add(ch.len_utf8());
            match ch {
                '"' => {
                    return Ok(OpenStepNode {
                        value: OpenStepValue::String {
                            value: out,
                            quoted: true,
                        },
                        span: ByteSpan {
                            start,
                            end: self.pos,
                        },
                    });
                }
                '\\' => {
                    let Some(esc) = self.rest().chars().next() else {
                        return Err(FastlaneError::PbxprojError {
                            message: format!(
                                "unterminated escape sequence in quoted string at byte offset {start}"
                            ),
                        });
                    };
                    self.pos = self.pos.saturating_add(esc.len_utf8());
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'U' => {
                            let hex_slice = self.rest().get(..4).unwrap_or("");
                            if hex_slice.len() == 4 {
                                if let Ok(code) = u32::from_str_radix(hex_slice, 16) {
                                    if let Some(decoded) = char::from_u32(code) {
                                        out.push(decoded);
                                        self.pos = self.pos.saturating_add(4);
                                        continue;
                                    }
                                }
                            }
                            out.push('U');
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }

        Err(FastlaneError::PbxprojError {
            message: format!("unterminated quoted string starting at byte offset {start}"),
        })
    }

    fn parse_bare_string(&mut self) -> Result<OpenStepNode, FastlaneError> {
        let start = self.pos;
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() {
            let b = bytes.get(self.pos).copied().unwrap_or(0);
            if !is_bare_char(b) {
                break;
            }
            // Stop before // or /* comments even though '/' is allowed in bare paths
            if b == b'/' {
                let next = bytes.get(self.pos + 1).copied();
                if matches!(next, Some(b'/') | Some(b'*')) {
                    break;
                }
            }
            self.pos += 1;
        }
        let text = self.src.get(start..self.pos).unwrap_or("");
        if text.is_empty() {
            return Err(FastlaneError::PbxprojError {
                message: format!("expected bare string at byte offset {start}"),
            });
        }
        Ok(OpenStepNode {
            value: OpenStepValue::String {
                value: text.to_string(),
                quoted: false,
            },
            span: ByteSpan {
                start,
                end: self.pos,
            },
        })
    }
}

fn is_bare_char(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'_'
            | b'.'
            | b'/'
            | b'$'
            | b'-'
            | b'+'
            | b':'
    )
}

fn decode_hex(b: u8) -> Result<u8, FastlaneError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(FastlaneError::PbxprojError {
            message: format!("invalid hex byte 0x{b:02x} in OpenStep data literal"),
        }),
    }
}

/// Format a string value in canonical Xcode OpenStep syntax:
/// bare when non-empty and every character is safe for unquoted Xcode atoms, quoted otherwise.
pub fn format_openstep_string(value: &str) -> String {
    let can_be_bare = !value.is_empty()
        && value.bytes().all(|b| {
            matches!(
                b,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'/'
            )
        })
        && !value.contains("//")
        && !value.contains("/*");

    if can_be_bare {
        value.to_string()
    } else {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    }
}

// ---------------------------------------------------------------------------
// High-Level Xcode Project Inspection & Non-Destructive Mutation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbxTargetSummary {
    pub uuid: String,
    pub name: String,
    pub product_type: Option<String>,
    pub build_configuration_list: Option<String>,
    pub configurations: Vec<PbxBuildConfigSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbxBuildConfigSummary {
    pub uuid: String,
    pub name: String,
    pub marketing_version: Option<String>,
    pub current_project_version: Option<String>,
    pub product_bundle_identifier: Option<String>,
    pub code_sign_style: Option<String>,
    pub development_team: Option<String>,
    pub provisioning_profile_specifier: Option<String>,
    pub code_sign_identity: Option<String>,
    pub build_settings: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbxprojSummary {
    pub archive_version: Option<String>,
    pub object_version: Option<String>,
    pub root_object: Option<String>,
    pub targets: Vec<PbxTargetSummary>,
    pub project_configurations: Vec<PbxBuildConfigSummary>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbxFilter {
    /// Target name (e.g. `"MyApp"`). When `None`, matches all native targets.
    pub target: Option<String>,
    /// Build configuration name (e.g. `"Release"` or `"Debug"`). When `None`, matches all.
    pub build_configuration: Option<String>,
    /// Also include project-level `XCBuildConfiguration`s when `target` is `None`.
    pub include_project_level: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeSigningUpdate {
    pub code_sign_style: Option<String>,
    pub team_id: Option<String>,
    pub profile_name: Option<String>,
    pub code_sign_identity: Option<String>,
    pub bundle_identifier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbxSettingChange {
    pub config_uuid: String,
    pub config_name: String,
    pub target_name: Option<String>,
    pub key: String,
    pub old_value: Option<String>,
    pub new_value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PbxMutationResult {
    pub content: String,
    pub changes: Vec<PbxSettingChange>,
}

struct ResolvedConfig<'a> {
    uuid: String,
    name: String,
    target_name: Option<String>,
    build_settings_node: &'a OpenStepNode,
}

fn extract_config_list_uuids(objects: &OpenStepNode, list_uuid: &str) -> Vec<String> {
    let Some(list_obj) = objects.dict_get(list_uuid) else {
        return Vec::new();
    };
    let Some(arr) = list_obj
        .dict_get("buildConfigurations")
        .and_then(OpenStepNode::as_array)
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(OpenStepNode::as_str)
        .map(String::from)
        .collect()
}

fn build_config_summary(uuid: &str, obj: &OpenStepNode) -> PbxBuildConfigSummary {
    let name = obj
        .dict_get("name")
        .and_then(OpenStepNode::as_str)
        .unwrap_or("")
        .to_string();
    let mut build_settings = BTreeMap::new();
    if let Some(entries) = obj
        .dict_get("buildSettings")
        .and_then(OpenStepNode::as_dict)
    {
        for entry in entries {
            if let Some(s) = entry.value.as_str() {
                build_settings.insert(entry.key.clone(), s.to_string());
            }
        }
    }
    PbxBuildConfigSummary {
        uuid: uuid.to_string(),
        name,
        marketing_version: build_settings.get("MARKETING_VERSION").cloned(),
        current_project_version: build_settings.get("CURRENT_PROJECT_VERSION").cloned(),
        product_bundle_identifier: build_settings.get("PRODUCT_BUNDLE_IDENTIFIER").cloned(),
        code_sign_style: build_settings.get("CODE_SIGN_STYLE").cloned(),
        development_team: build_settings.get("DEVELOPMENT_TEAM").cloned(),
        provisioning_profile_specifier: build_settings
            .get("PROVISIONING_PROFILE_SPECIFIER")
            .cloned(),
        code_sign_identity: build_settings.get("CODE_SIGN_IDENTITY").cloned(),
        build_settings,
    }
}

/// Inspect a `project.pbxproj` file and extract targets, build configurations, versions,
/// bundle identifiers, and code signing settings.
pub fn inspect_pbxproj(content: &str) -> Result<PbxprojSummary, FastlaneError> {
    let root = parse_openstep_plist(content)?;
    let objects = root
        .dict_get("objects")
        .ok_or_else(|| FastlaneError::PbxprojError {
            message: "missing 'objects' dictionary in project.pbxproj".to_string(),
        })?;
    let object_entries = objects
        .as_dict()
        .ok_or_else(|| FastlaneError::PbxprojError {
            message: "'objects' must be a dictionary in project.pbxproj".to_string(),
        })?;

    let archive_version = root
        .dict_get("archiveVersion")
        .and_then(OpenStepNode::as_str)
        .map(String::from);
    let object_version = root
        .dict_get("objectVersion")
        .and_then(OpenStepNode::as_str)
        .map(String::from);
    let root_object = root
        .dict_get("rootObject")
        .and_then(OpenStepNode::as_str)
        .map(String::from);

    let mut project_configurations = Vec::new();
    let mut target_uuids_order = Vec::new();
    if let Some(ref root_uuid) = root_object {
        if let Some(proj_obj) = objects.dict_get(root_uuid) {
            if let Some(list_uuid) = proj_obj
                .dict_get("buildConfigurationList")
                .and_then(OpenStepNode::as_str)
            {
                for cfg_uuid in extract_config_list_uuids(objects, list_uuid) {
                    if let Some(cfg_obj) = objects.dict_get(&cfg_uuid) {
                        project_configurations.push(build_config_summary(&cfg_uuid, cfg_obj));
                    }
                }
            }
            if let Some(t_arr) = proj_obj
                .dict_get("targets")
                .and_then(OpenStepNode::as_array)
            {
                for t in t_arr {
                    if let Some(u) = t.as_str() {
                        target_uuids_order.push(u.to_string());
                    }
                }
            }
        }
    }

    // Fallback: discover any PBXNativeTarget not listed in rootObject.targets
    let mut seen_targets: BTreeSet<String> = target_uuids_order.iter().cloned().collect();
    for entry in object_entries {
        if entry.value.dict_get("isa").and_then(OpenStepNode::as_str) == Some("PBXNativeTarget")
            && seen_targets.insert(entry.key.clone())
        {
            target_uuids_order.push(entry.key.clone());
        }
    }

    let mut targets = Vec::new();
    for t_uuid in target_uuids_order {
        let Some(t_obj) = objects.dict_get(&t_uuid) else {
            continue;
        };
        let name = t_obj
            .dict_get("name")
            .and_then(OpenStepNode::as_str)
            .unwrap_or("")
            .to_string();
        let product_type = t_obj
            .dict_get("productType")
            .and_then(OpenStepNode::as_str)
            .map(String::from);
        let list_uuid = t_obj
            .dict_get("buildConfigurationList")
            .and_then(OpenStepNode::as_str)
            .map(String::from);
        let mut configurations = Vec::new();
        if let Some(ref lu) = list_uuid {
            for cfg_uuid in extract_config_list_uuids(objects, lu) {
                if let Some(cfg_obj) = objects.dict_get(&cfg_uuid) {
                    configurations.push(build_config_summary(&cfg_uuid, cfg_obj));
                }
            }
        }
        targets.push(PbxTargetSummary {
            uuid: t_uuid,
            name,
            product_type,
            build_configuration_list: list_uuid,
            configurations,
        });
    }

    Ok(PbxprojSummary {
        archive_version,
        object_version,
        root_object,
        targets,
        project_configurations,
    })
}

fn select_target_configs<'a>(
    root: &'a OpenStepNode,
    filter: &PbxFilter,
) -> Result<Vec<ResolvedConfig<'a>>, FastlaneError> {
    let objects = root
        .dict_get("objects")
        .ok_or_else(|| FastlaneError::PbxprojError {
            message: "missing 'objects' dictionary in project.pbxproj".to_string(),
        })?;
    let object_entries = objects
        .as_dict()
        .ok_or_else(|| FastlaneError::PbxprojError {
            message: "'objects' must be a dictionary in project.pbxproj".to_string(),
        })?;

    let mut selected = Vec::new();
    let mut seen_cfg_uuids = BTreeSet::new();

    // Collect PBXNativeTarget list in deterministic order
    let mut target_uuids = Vec::new();
    if let Some(root_uuid) = root.dict_get("rootObject").and_then(OpenStepNode::as_str) {
        if let Some(proj_obj) = objects.dict_get(root_uuid) {
            if let Some(t_arr) = proj_obj
                .dict_get("targets")
                .and_then(OpenStepNode::as_array)
            {
                for item in t_arr {
                    if let Some(u) = item.as_str() {
                        target_uuids.push(u.to_string());
                    }
                }
            }
        }
    }
    let mut seen_t: BTreeSet<String> = target_uuids.iter().cloned().collect();
    for entry in object_entries {
        if entry.value.dict_get("isa").and_then(OpenStepNode::as_str) == Some("PBXNativeTarget")
            && seen_t.insert(entry.key.clone())
        {
            target_uuids.push(entry.key.clone());
        }
    }

    let mut matched_target = false;
    for t_uuid in &target_uuids {
        let Some(t_obj) = objects.dict_get(t_uuid) else {
            continue;
        };
        let t_name = t_obj
            .dict_get("name")
            .and_then(OpenStepNode::as_str)
            .unwrap_or("");
        if let Some(ref wanted_target) = filter.target {
            if t_name != wanted_target {
                continue;
            }
        }
        matched_target = true;

        if let Some(list_uuid) = t_obj
            .dict_get("buildConfigurationList")
            .and_then(OpenStepNode::as_str)
        {
            for cfg_uuid in extract_config_list_uuids(objects, list_uuid) {
                if !seen_cfg_uuids.insert(cfg_uuid.clone()) {
                    continue;
                }
                let Some(cfg_obj) = objects.dict_get(&cfg_uuid) else {
                    continue;
                };
                let cfg_name = cfg_obj
                    .dict_get("name")
                    .and_then(OpenStepNode::as_str)
                    .unwrap_or("");
                if let Some(ref wanted_cfg) = filter.build_configuration {
                    if cfg_name != wanted_cfg {
                        continue;
                    }
                }
                if let Some(bs) = cfg_obj.dict_get("buildSettings") {
                    selected.push(ResolvedConfig {
                        uuid: cfg_uuid,
                        name: cfg_name.to_string(),
                        target_name: Some(t_name.to_string()),
                        build_settings_node: bs,
                    });
                }
            }
        }
    }

    if let Some(ref wanted_target) = filter.target {
        if !matched_target {
            return Err(FastlaneError::PbxprojError {
                message: format!("target '{wanted_target}' not found in project.pbxproj"),
            });
        }
    }

    // Include project-level configurations if requested or if no native targets exist at all
    if filter.target.is_none() && (filter.include_project_level || target_uuids.is_empty()) {
        if let Some(root_uuid) = root.dict_get("rootObject").and_then(OpenStepNode::as_str) {
            if let Some(proj_obj) = objects.dict_get(root_uuid) {
                if let Some(list_uuid) = proj_obj
                    .dict_get("buildConfigurationList")
                    .and_then(OpenStepNode::as_str)
                {
                    for cfg_uuid in extract_config_list_uuids(objects, list_uuid) {
                        if !seen_cfg_uuids.insert(cfg_uuid.clone()) {
                            continue;
                        }
                        let Some(cfg_obj) = objects.dict_get(&cfg_uuid) else {
                            continue;
                        };
                        let cfg_name = cfg_obj
                            .dict_get("name")
                            .and_then(OpenStepNode::as_str)
                            .unwrap_or("");
                        if let Some(ref wanted_cfg) = filter.build_configuration {
                            if cfg_name != wanted_cfg {
                                continue;
                            }
                        }
                        if let Some(bs) = cfg_obj.dict_get("buildSettings") {
                            selected.push(ResolvedConfig {
                                uuid: cfg_uuid,
                                name: cfg_name.to_string(),
                                target_name: None,
                                build_settings_node: bs,
                            });
                        }
                    }
                }
            }
        }
    }

    if selected.is_empty() {
        return Err(FastlaneError::PbxprojError {
            message: "no matching XCBuildConfiguration entries found in project.pbxproj"
                .to_string(),
        });
    }

    Ok(selected)
}

#[derive(Debug, Clone)]
struct ByteEdit {
    start: usize,
    end: usize,
    replacement: String,
}

fn detect_entry_indent(src: &str, bs_node: &OpenStepNode) -> String {
    if let Some(first_entry) = bs_node.as_dict().and_then(|d| d.first()) {
        let prefix = src.get(..first_entry.key_span.start).unwrap_or("");
        if let Some(last_nl) = prefix.rfind('\n') {
            let line_prefix = prefix.get(last_nl + 1..).unwrap_or("");
            if line_prefix.bytes().all(|b| b == b'\t' || b == b' ') {
                return line_prefix.to_string();
            }
        }
    }
    "\t\t\t\t".to_string()
}

fn plan_setting_edit(
    src: &str,
    cfg: &ResolvedConfig<'_>,
    key: &str,
    new_value: &str,
) -> Result<(ByteEdit, PbxSettingChange), FastlaneError> {
    let formatted_val = format_openstep_string(new_value);
    if let Some(existing) = cfg.build_settings_node.dict_get_entry(key) {
        let old_val = existing.value.as_str().map(String::from);
        let edit = ByteEdit {
            start: existing.value.span.start,
            end: existing.value.span.end,
            replacement: formatted_val,
        };
        let change = PbxSettingChange {
            config_uuid: cfg.uuid.clone(),
            config_name: cfg.name.clone(),
            target_name: cfg.target_name.clone(),
            key: key.to_string(),
            old_value: old_val,
            new_value: new_value.to_string(),
        };
        return Ok((edit, change));
    }

    // Insert missing key cleanly before the closing brace of buildSettings, preserving indentation
    let OpenStepValue::Dict {
        closing_brace_pos, ..
    } = cfg.build_settings_node.value
    else {
        return Err(FastlaneError::PbxprojError {
            message: format!("buildSettings in config {} is not a dictionary", cfg.uuid),
        });
    };

    let indent = detect_entry_indent(src, cfg.build_settings_node);
    let formatted_key = format_openstep_string(key);

    // Find start of closing brace line so insertion sits neatly above the closing `};`
    let before_brace = src.get(..closing_brace_pos).unwrap_or("");
    let insert_pos = match before_brace.rfind('\n') {
        Some(nl) => nl + 1,
        None => closing_brace_pos,
    };
    let line_ending = if src.contains("\r\n") { "\r\n" } else { "\n" };
    let replacement = format!("{indent}{formatted_key} = {formatted_val};{line_ending}");

    let edit = ByteEdit {
        start: insert_pos,
        end: insert_pos,
        replacement,
    };
    let change = PbxSettingChange {
        config_uuid: cfg.uuid.clone(),
        config_name: cfg.name.clone(),
        target_name: cfg.target_name.clone(),
        key: key.to_string(),
        old_value: None,
        new_value: new_value.to_string(),
    };
    Ok((edit, change))
}

fn apply_edits(src: &str, mut edits: Vec<ByteEdit>) -> Result<String, FastlaneError> {
    // Sort descending by start offset; for identical insertion points preserve deterministic key order
    edits.sort_by(|a, b| b.start.cmp(&a.start).then_with(|| b.end.cmp(&a.end)));
    let mut out = src.to_string();
    for edit in edits {
        if edit.start <= edit.end
            && edit.end <= out.len()
            && out.is_char_boundary(edit.start)
            && out.is_char_boundary(edit.end)
        {
            out.replace_range(edit.start..edit.end, &edit.replacement);
        } else {
            return Err(FastlaneError::PbxprojError {
                message: "invalid byte replacement span while mutating project.pbxproj".to_string(),
            });
        }
    }
    Ok(out)
}

/// Non-destructively bump or set `MARKETING_VERSION` across matching Xcode build configurations.
pub fn increment_pbxproj_version_number(
    content: &str,
    update: VersionUpdate,
    filter: &PbxFilter,
) -> Result<PbxMutationResult, FastlaneError> {
    let root = parse_openstep_plist(content)?;
    let configs = select_target_configs(&root, filter)?;
    let mut edits = Vec::new();
    let mut changes = Vec::new();

    for cfg in &configs {
        let current = cfg
            .build_settings_node
            .dict_get("MARKETING_VERSION")
            .and_then(OpenStepNode::as_str);
        let next = match &update {
            VersionUpdate::Set(v) => v.clone(),
            VersionUpdate::Bump(kind) => {
                let cur = current.ok_or_else(|| FastlaneError::PbxprojError {
                    message: format!(
                        "MARKETING_VERSION not found in config '{}' ({})",
                        cfg.name, cfg.uuid
                    ),
                })?;
                bump_semver(cur, *kind).map_err(|e| FastlaneError::PbxprojError {
                    message: e.to_string(),
                })?
            }
        };
        let (edit, change) = plan_setting_edit(content, cfg, "MARKETING_VERSION", &next)?;
        edits.push(edit);
        changes.push(change);
    }

    let mutated = apply_edits(content, edits)?;
    Ok(PbxMutationResult {
        content: mutated,
        changes,
    })
}

/// Non-destructively increment or set `CURRENT_PROJECT_VERSION` across matching Xcode build configurations.
pub fn increment_pbxproj_build_number(
    content: &str,
    update: BuildNumberUpdate,
    filter: &PbxFilter,
) -> Result<PbxMutationResult, FastlaneError> {
    let root = parse_openstep_plist(content)?;
    let configs = select_target_configs(&root, filter)?;
    let mut edits = Vec::new();
    let mut changes = Vec::new();

    for cfg in &configs {
        let current = cfg
            .build_settings_node
            .dict_get("CURRENT_PROJECT_VERSION")
            .and_then(OpenStepNode::as_str);
        let next = match &update {
            BuildNumberUpdate::Set(v) => v.clone(),
            BuildNumberUpdate::Increment => {
                let cur = current.ok_or_else(|| FastlaneError::PbxprojError {
                    message: format!(
                        "CURRENT_PROJECT_VERSION not found in config '{}' ({})",
                        cfg.name, cfg.uuid
                    ),
                })?;
                increment_build_string(cur).map_err(|e| FastlaneError::PbxprojError {
                    message: e.to_string(),
                })?
            }
        };
        let (edit, change) = plan_setting_edit(content, cfg, "CURRENT_PROJECT_VERSION", &next)?;
        edits.push(edit);
        changes.push(change);
    }

    let mutated = apply_edits(content, edits)?;
    Ok(PbxMutationResult {
        content: mutated,
        changes,
    })
}

/// Non-destructively update `PRODUCT_BUNDLE_IDENTIFIER` across matching Xcode build configurations.
pub fn update_pbxproj_app_identifier(
    content: &str,
    bundle_id: &str,
    filter: &PbxFilter,
) -> Result<PbxMutationResult, FastlaneError> {
    if bundle_id.trim().is_empty() {
        return Err(FastlaneError::PbxprojError {
            message: "bundle identifier cannot be empty".to_string(),
        });
    }
    let root = parse_openstep_plist(content)?;
    let configs = select_target_configs(&root, filter)?;
    let mut edits = Vec::new();
    let mut changes = Vec::new();

    for cfg in &configs {
        let (edit, change) =
            plan_setting_edit(content, cfg, "PRODUCT_BUNDLE_IDENTIFIER", bundle_id)?;
        edits.push(edit);
        changes.push(change);
    }

    let mutated = apply_edits(content, edits)?;
    Ok(PbxMutationResult {
        content: mutated,
        changes,
    })
}

/// Non-destructively update Xcode code signing settings (`CODE_SIGN_STYLE`, `DEVELOPMENT_TEAM`,
/// `PROVISIONING_PROFILE_SPECIFIER`, `CODE_SIGN_IDENTITY`, and optional `PRODUCT_BUNDLE_IDENTIFIER`).
pub fn update_pbxproj_code_signing(
    content: &str,
    update: &CodeSigningUpdate,
    filter: &PbxFilter,
) -> Result<PbxMutationResult, FastlaneError> {
    let mut updates: Vec<(&str, &str)> = Vec::new();
    if let Some(ref style) = update.code_sign_style {
        updates.push(("CODE_SIGN_STYLE", style.as_str()));
    }
    if let Some(ref team) = update.team_id {
        updates.push(("DEVELOPMENT_TEAM", team.as_str()));
    }
    if let Some(ref profile) = update.profile_name {
        updates.push(("PROVISIONING_PROFILE_SPECIFIER", profile.as_str()));
    }
    if let Some(ref identity) = update.code_sign_identity {
        updates.push(("CODE_SIGN_IDENTITY", identity.as_str()));
    }
    if let Some(ref bundle_id) = update.bundle_identifier {
        updates.push(("PRODUCT_BUNDLE_IDENTIFIER", bundle_id.as_str()));
    }
    if updates.is_empty() {
        return Err(FastlaneError::PbxprojError {
            message: "update_code_signing_settings requires at least one setting to update"
                .to_string(),
        });
    }

    // Apply each setting sequentially via re-parse if insertions occur so multiple insertions
    // into the same buildSettings block never collide on byte offsets while staying deterministic.
    let mut current_content = content.to_string();
    let mut all_changes = Vec::new();

    for (key, value) in updates {
        let root = parse_openstep_plist(&current_content)?;
        let configs = select_target_configs(&root, filter)?;
        let mut edits = Vec::new();
        for cfg in &configs {
            let (edit, change) = plan_setting_edit(&current_content, cfg, key, value)?;
            edits.push(edit);
            all_changes.push(change);
        }
        current_content = apply_edits(&current_content, edits)?;
    }

    Ok(PbxMutationResult {
        content: current_content,
        changes: all_changes,
    })
}

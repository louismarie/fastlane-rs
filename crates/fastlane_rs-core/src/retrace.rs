//! Pure-Rust ProGuard / R8 `mapping.txt` Parser & Deterministic Android Stack-Trace Retracer.
//!
//! Zero `unsafe`, zero `.unwrap()`/`.expect()` in library code:
//! - Parses standard ProGuard and R8 `mapping.txt` files:
//!   - Metadata comments (`# compiler: R8`, `# compiler_version`, `# min_api`, `# pg_map_id`,
//!     `# pg_map_hash`) and R8 JSON annotations (`# {"id":"sourceFile","fileName":"..."}`,
//!     `# {"id":"com.android.tools.r8.synthesized"}`).
//!   - Class renames (`com.example.Foo -> a.b.c:`).
//!   - Field renames (`int retryCount -> a`).
//!   - Method mappings with and without obfuscated/original line ranges
//!     (`start:end:returnType origName(args):origStart:origEnd -> obfName`), including
//!     multi-level R8 inline frame chains and overloaded-method line-range disambiguation.
//! - Deterministically deobfuscates Android/JVM crash stack traces (`at ...`, `Caused by:`,
//!   `Suppressed:`, `Exception in thread "..."`, bare exception headers, inner classes,
//!   inline frame expansion, and framework frame passthrough).

use crate::error::FastlaneError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Maximum mapping file byte size accepted (64 MiB).
pub const MAX_MAPPING_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of lines accepted in a single mapping file.
pub const MAX_MAPPING_LINES: usize = 2_000_000;
/// Maximum number of lines accepted in a single crash stack trace.
pub const MAX_STACK_TRACE_LINES: usize = 100_000;

/// Header metadata extracted from `# key: value` R8/ProGuard mapping comments.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProguardMappingMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_api: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_map_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_map_hash: Option<String>,
}

/// Summary counts and metadata of a parsed ProGuard/R8 mapping file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProguardMappingSummary {
    pub class_count: usize,
    pub method_mapping_count: usize,
    pub field_mapping_count: usize,
    pub metadata: ProguardMappingMetadata,
}

/// A parsed field rename entry inside a ProGuard/R8 class section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldMapping {
    pub field_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_class: Option<String>,
    pub original_name: String,
    pub obfuscated_name: String,
    pub synthesized: bool,
}

/// A single method mapping record (which may participate in an inline frame chain).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MethodMapping {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscated_start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscated_end_line: Option<u32>,
    pub return_type: String,
    /// Explicit owning class when an inlined method originates from another class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_class: Option<String>,
    pub original_name: String,
    pub arguments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_end_line: Option<u32>,
    pub obfuscated_name: String,
    pub synthesized: bool,
}

impl MethodMapping {
    /// True if this entry maps to a single fixed original source line (typical of inlined call sites).
    fn is_single_original_line(&self) -> bool {
        match (self.original_start_line, self.original_end_line) {
            (Some(s), Some(e)) => s == e,
            (Some(_), None) => true,
            _ => false,
        }
    }

    /// True if this entry's obfuscated line range covers `line` (or has no line range restriction).
    fn matches_obfuscated_line(&self, line: Option<u32>) -> bool {
        match (self.obfuscated_start_line, self.obfuscated_end_line, line) {
            (Some(s), Some(e), Some(l)) => l >= s && l <= e,
            (None, None, _) => true,
            (Some(_), Some(_), None) => true,
            _ => false,
        }
    }

    /// Compute the exact deobfuscated original source line number given the obfuscated stack frame line.
    pub fn resolve_original_line(
        &self,
        obf_line: Option<u32>,
        is_inline_frame: bool,
    ) -> Option<u32> {
        match (
            self.obfuscated_start_line,
            self.obfuscated_end_line,
            self.original_start_line,
            self.original_end_line,
            obf_line,
        ) {
            // Explicit original start and end
            (Some(os), Some(oe), Some(orig_s), Some(orig_e), Some(l)) => {
                if orig_s == orig_e {
                    Some(orig_s)
                } else {
                    let offset = l.saturating_sub(os);
                    let mapped = orig_s.saturating_add(offset);
                    if oe.saturating_sub(os) == orig_e.saturating_sub(orig_s) {
                        Some(mapped)
                    } else {
                        Some(mapped.min(orig_e))
                    }
                }
            }
            // Explicit original start only (`start:end:method:origStart`)
            (Some(os), Some(oe), Some(orig_s), None, Some(l)) => {
                if os == oe || is_inline_frame {
                    Some(orig_s)
                } else {
                    Some(orig_s.saturating_add(l.saturating_sub(os)))
                }
            }
            // Obfuscated range present, no explicit original range -> preserve obfuscated line
            (Some(_), Some(_), None, None, Some(l)) => Some(l),
            // No obfuscated line provided in stack trace (e.g. Unknown Source)
            (_, _, Some(orig_s), _, None) => Some(orig_s),
            // No line mappings at all -> preserve input line if any
            (None, None, None, None, l) => l,
            _ => obf_line,
        }
    }
}

/// A parsed class section inside a ProGuard/R8 `mapping.txt`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClassMapping {
    pub original_name: String,
    pub obfuscated_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    pub synthesized: bool,
    pub fields: Vec<FieldMapping>,
    /// Methods keyed by obfuscated method name (preserving exact declaration order for inline chains).
    pub methods_by_obfuscated: BTreeMap<String, Vec<MethodMapping>>,
}

/// Complete parsed ProGuard / R8 mapping table indexed deterministically by obfuscated & original names.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProguardMapping {
    pub metadata: ProguardMappingMetadata,
    /// `obfuscated_class_name -> ClassMapping`
    pub classes_by_obfuscated: BTreeMap<String, ClassMapping>,
    /// `original_class_name -> obfuscated_class_name`
    pub original_to_obfuscated: BTreeMap<String, String>,
    /// `original_class_name -> explicit R8 sourceFile`
    pub original_source_files: BTreeMap<String, String>,
}

impl ProguardMapping {
    /// Produce a deterministic summary of counts and R8 metadata.
    pub fn summary(&self) -> ProguardMappingSummary {
        let mut method_mapping_count = 0usize;
        let mut field_mapping_count = 0usize;
        for cls in self.classes_by_obfuscated.values() {
            field_mapping_count += cls.fields.len();
            for v in cls.methods_by_obfuscated.values() {
                method_mapping_count += v.len();
            }
        }
        ProguardMappingSummary {
            class_count: self.classes_by_obfuscated.len(),
            method_mapping_count,
            field_mapping_count,
            metadata: self.metadata.clone(),
        }
    }

    /// Look up the original class name for an obfuscated class name.
    pub fn retrace_class_name<'a>(&'a self, obfuscated: &str) -> Option<&'a str> {
        self.classes_by_obfuscated
            .get(obfuscated)
            .map(|c| c.original_name.as_str())
    }

    /// Look up original field name(s) for `(obfuscated_class, obfuscated_field)`.
    pub fn retrace_field_names(
        &self,
        obfuscated_class: &str,
        obfuscated_field: &str,
    ) -> Vec<FieldMapping> {
        let Some(cls) = self.classes_by_obfuscated.get(obfuscated_class) else {
            return Vec::new();
        };
        cls.fields
            .iter()
            .filter(|f| f.obfuscated_name == obfuscated_field)
            .cloned()
            .collect()
    }

    /// Determine the best source filename for an original Java/Kotlin class name.
    pub fn source_file_for_original_class(
        &self,
        original_class: &str,
        obfuscated_source_file: Option<&str>,
    ) -> String {
        if let Some(sf) = self.original_source_files.get(original_class) {
            return sf.clone();
        }
        // Check outer class source file if inner class (`Outer$Inner`)
        if let Some((outer, _)) = original_class.split_once('$') {
            if let Some(sf) = self.original_source_files.get(outer) {
                return sf.clone();
            }
        }
        if let Some(raw_sf) = obfuscated_source_file {
            let trimmed = raw_sf.trim();
            if !trimmed.is_empty()
                && trimmed != "SourceFile"
                && trimmed != "Unknown Source"
                && trimmed != "Proguard"
                && trimmed != "R8"
                && (trimmed.ends_with(".kt") || trimmed.ends_with(".java"))
            {
                return trimmed.to_string();
            }
        }
        infer_java_source_file(original_class)
    }
}

/// A single deobfuscated stack frame produced from retracing an obfuscated frame.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedFrame {
    pub class_name: String,
    pub method_name: String,
    pub source_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_number: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    pub inlined: bool,
    pub synthesized: bool,
}

impl ResolvedFrame {
    /// Format as a standard JVM/Android stack trace location (`com.pkg.Cls.method(File.kt:42)`).
    pub fn format_frame(&self) -> String {
        match self.line_number {
            Some(line) => format!(
                "{}.{}({}:{})",
                self.class_name, self.method_name, self.source_file, line
            ),
            None => format!(
                "{}.{}({})",
                self.class_name, self.method_name, self.source_file
            ),
        }
    }
}

/// Retracing result for a single stack-trace frame line.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetracedFrame {
    pub line_index: usize,
    pub raw_line: String,
    pub obfuscated_class: String,
    pub obfuscated_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscated_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscated_line: Option<u32>,
    pub mapped: bool,
    pub ambiguous: bool,
    pub expanded_frames: Vec<ResolvedFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ambiguous_alternatives: Vec<Vec<ResolvedFrame>>,
}

/// Full deterministic stack-trace retracing report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetraceReport {
    pub retraced_trace: String,
    pub frames: Vec<RetracedFrame>,
    pub exception_classes_mapped: usize,
    pub frames_total: usize,
    pub frames_mapped: usize,
    pub inline_frames_expanded: usize,
    pub ambiguous_frames: usize,
    pub unmapped_frames: usize,
    pub mapping_summary: ProguardMappingSummary,
}

// ---------------------------------------------------------------------------
// ProGuard / R8 `mapping.txt` Parser
// ---------------------------------------------------------------------------

/// Read and parse a ProGuard / R8 `mapping.txt` file from disk.
pub fn parse_proguard_mapping_file(path: &Path) -> Result<ProguardMapping, FastlaneError> {
    let content = fs::read_to_string(path)?;
    parse_proguard_mapping(&content)
}

/// Parse a ProGuard / R8 `mapping.txt` string into a deterministic lookup table.
pub fn parse_proguard_mapping(input: &str) -> Result<ProguardMapping, FastlaneError> {
    if input.len() > MAX_MAPPING_BYTES {
        return Err(FastlaneError::RetraceError {
            message: format!(
                "mapping file size {} bytes exceeds maximum limit of {} bytes",
                input.len(),
                MAX_MAPPING_BYTES
            ),
        });
    }

    let mut mapping = ProguardMapping::default();
    let mut current_class: Option<ClassMapping> = None;
    let mut last_member_kind: Option<LastMemberKind> = None;

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        if line_no > MAX_MAPPING_LINES {
            return Err(FastlaneError::RetraceError {
                message: format!("mapping file exceeds maximum line limit of {MAX_MAPPING_LINES}"),
            });
        }

        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Comment / R8 metadata line
        if let Some(comment_body) = trimmed.strip_prefix('#') {
            let body = comment_body.trim();
            if body.starts_with('{') && body.ends_with('}') {
                apply_r8_json_comment(body, current_class.as_mut(), last_member_kind.as_ref());
            } else if current_class.is_none() {
                parse_header_metadata_comment(body, &mut mapping.metadata);
            }
            continue;
        }

        let is_indented = line.starts_with(' ') || line.starts_with('\t');
        if !is_indented {
            // Flush previous class
            if let Some(cls) = current_class.take() {
                insert_class_mapping(&mut mapping, cls);
            }
            last_member_kind = None;

            let Some((orig_raw, obf_raw)) = trimmed.split_once(" -> ") else {
                return Err(FastlaneError::RetraceError {
                    message: format!(
                        "line {line_no}: invalid class mapping (missing ' -> '): '{trimmed}'"
                    ),
                });
            };
            let orig = orig_raw.trim();
            let obf = obf_raw.trim().trim_end_matches(':').trim();
            if orig.is_empty() || obf.is_empty() {
                return Err(FastlaneError::RetraceError {
                    message: format!(
                        "line {line_no}: class mapping has empty original or obfuscated name"
                    ),
                });
            }

            current_class = Some(ClassMapping {
                original_name: orig.to_string(),
                obfuscated_name: obf.to_string(),
                source_file: None,
                synthesized: false,
                fields: Vec::new(),
                methods_by_obfuscated: BTreeMap::new(),
            });
        } else {
            let Some(ref mut cls) = current_class else {
                return Err(FastlaneError::RetraceError {
                    message: format!(
                        "line {line_no}: indented member mapping before any class header"
                    ),
                });
            };
            let Some((left_raw, obf_raw)) = trimmed.split_once(" -> ") else {
                return Err(FastlaneError::RetraceError {
                    message: format!(
                        "line {line_no}: invalid member mapping (missing ' -> '): '{trimmed}'"
                    ),
                });
            };
            let left = left_raw.trim();
            let obf_name = obf_raw.trim();
            if left.is_empty() || obf_name.is_empty() {
                return Err(FastlaneError::RetraceError {
                    message: format!(
                        "line {line_no}: member mapping has empty left-hand side or obfuscated name"
                    ),
                });
            }

            if left.contains('(') && left.contains(')') {
                let method = parse_method_mapping(left, obf_name, line_no)?;
                let key = method.obfuscated_name.clone();
                let list = cls.methods_by_obfuscated.entry(key.clone()).or_default();
                let member_idx = list.len();
                list.push(method);
                last_member_kind = Some(LastMemberKind::Method {
                    obf_name: key,
                    index: member_idx,
                });
            } else {
                let field = parse_field_mapping(left, obf_name, line_no)?;
                let member_idx = cls.fields.len();
                cls.fields.push(field);
                last_member_kind = Some(LastMemberKind::Field { index: member_idx });
            }
        }
    }

    if let Some(cls) = current_class.take() {
        insert_class_mapping(&mut mapping, cls);
    }

    Ok(mapping)
}

enum LastMemberKind {
    Method { obf_name: String, index: usize },
    Field { index: usize },
}

fn insert_class_mapping(mapping: &mut ProguardMapping, cls: ClassMapping) {
    if let Some(ref sf) = cls.source_file {
        mapping
            .original_source_files
            .insert(cls.original_name.clone(), sf.clone());
    }
    mapping
        .original_to_obfuscated
        .insert(cls.original_name.clone(), cls.obfuscated_name.clone());
    mapping
        .classes_by_obfuscated
        .insert(cls.obfuscated_name.clone(), cls);
}

fn parse_header_metadata_comment(body: &str, meta: &mut ProguardMappingMetadata) {
    let Some((k, v)) = body.split_once(':') else {
        return;
    };
    let key = k.trim();
    let val = v.trim();
    if val.is_empty() {
        return;
    }
    match key {
        "compiler" => meta.compiler = Some(val.to_string()),
        "compiler_version" => meta.compiler_version = Some(val.to_string()),
        "min_api" => {
            if let Ok(n) = val.parse::<u32>() {
                meta.min_api = Some(n);
            }
        }
        "pg_map_id" => meta.pg_map_id = Some(val.to_string()),
        "pg_map_hash" => meta.pg_map_hash = Some(val.to_string()),
        _ => {}
    }
}

fn apply_r8_json_comment(
    json_str: &str,
    current_class: Option<&mut ClassMapping>,
    last_member: Option<&LastMemberKind>,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return;
    };
    let Some(id) = val.get("id").and_then(serde_json::Value::as_str) else {
        return;
    };
    let Some(cls) = current_class else {
        return;
    };
    match id {
        "sourceFile" => {
            if let Some(file_name) = val.get("fileName").and_then(serde_json::Value::as_str) {
                if !file_name.trim().is_empty() {
                    cls.source_file = Some(file_name.trim().to_string());
                }
            }
        }
        "com.android.tools.r8.synthesized" => match last_member {
            None => cls.synthesized = true,
            Some(LastMemberKind::Field { index }) => {
                if let Some(f) = cls.fields.get_mut(*index) {
                    f.synthesized = true;
                }
            }
            Some(LastMemberKind::Method { obf_name, index }) => {
                if let Some(list) = cls.methods_by_obfuscated.get_mut(obf_name) {
                    if let Some(m) = list.get_mut(*index) {
                        m.synthesized = true;
                    }
                }
            }
        },
        _ => {}
    }
}

fn parse_field_mapping(
    left: &str,
    obf_name: &str,
    line_no: usize,
) -> Result<FieldMapping, FastlaneError> {
    let Some((ty_raw, name_raw)) = left.split_once(' ') else {
        return Err(FastlaneError::RetraceError {
            message: format!("line {line_no}: malformed field mapping '{left}'"),
        });
    };
    let field_type = ty_raw.trim().to_string();
    let full_name = name_raw.trim();
    if field_type.is_empty() || full_name.is_empty() {
        return Err(FastlaneError::RetraceError {
            message: format!("line {line_no}: field mapping missing type or name"),
        });
    }
    let (owner_class, original_name) = match full_name.rsplit_once('.') {
        Some((owner, field)) if !owner.is_empty() && !field.is_empty() => {
            (Some(owner.to_string()), field.to_string())
        }
        _ => (None, full_name.to_string()),
    };
    Ok(FieldMapping {
        field_type,
        owner_class,
        original_name,
        obfuscated_name: obf_name.to_string(),
        synthesized: false,
    })
}

fn parse_method_mapping(
    left: &str,
    obf_name: &str,
    line_no: usize,
) -> Result<MethodMapping, FastlaneError> {
    let Some((prefix_raw, rest_raw)) = left.split_once(' ') else {
        return Err(FastlaneError::RetraceError {
            message: format!("line {line_no}: malformed method mapping '{left}'"),
        });
    };
    let prefix = prefix_raw.trim();
    let rest = rest_raw.trim();

    let (obfuscated_start_line, obfuscated_end_line, return_type) = if prefix.contains(':') {
        let mut parts = prefix.splitn(3, ':');
        let s_str = parts.next().unwrap_or("");
        let e_str = parts.next().unwrap_or("");
        let ret_str = parts.next().unwrap_or("");
        let start = s_str
            .parse::<u32>()
            .map_err(|_| FastlaneError::RetraceError {
                message: format!("line {line_no}: invalid obfuscated start line '{s_str}'"),
            })?;
        let end = e_str
            .parse::<u32>()
            .map_err(|_| FastlaneError::RetraceError {
                message: format!("line {line_no}: invalid obfuscated end line '{e_str}'"),
            })?;
        if end < start {
            return Err(FastlaneError::RetraceError {
                message: format!("line {line_no}: obfuscated end line {end} < start line {start}"),
            });
        }
        if ret_str.is_empty() {
            return Err(FastlaneError::RetraceError {
                message: format!("line {line_no}: method mapping missing return type"),
            });
        }
        (Some(start), Some(end), ret_str.to_string())
    } else {
        if prefix.is_empty() {
            return Err(FastlaneError::RetraceError {
                message: format!("line {line_no}: method mapping missing return type"),
            });
        }
        (None, None, prefix.to_string())
    };

    let open_paren = rest.find('(').ok_or_else(|| FastlaneError::RetraceError {
        message: format!("line {line_no}: method mapping missing '('"),
    })?;
    let close_paren = rest.rfind(')').ok_or_else(|| FastlaneError::RetraceError {
        message: format!("line {line_no}: method mapping missing ')'"),
    })?;
    if close_paren < open_paren {
        return Err(FastlaneError::RetraceError {
            message: format!("line {line_no}: mismatched parentheses in method mapping"),
        });
    }

    let name_part = rest.get(..open_paren).unwrap_or("").trim();
    let args_part = rest.get(open_paren + 1..close_paren).unwrap_or("").trim();
    let suffix_part = rest.get(close_paren + 1..).unwrap_or("").trim();

    if name_part.is_empty() {
        return Err(FastlaneError::RetraceError {
            message: format!("line {line_no}: method mapping missing original method name"),
        });
    }

    let (owner_class, original_name) = match name_part.rsplit_once('.') {
        Some((owner, m)) if !owner.is_empty() && !m.is_empty() => {
            (Some(owner.to_string()), m.to_string())
        }
        _ => (None, name_part.to_string()),
    };

    let arguments: Vec<String> = if args_part.is_empty() {
        Vec::new()
    } else {
        args_part
            .split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect()
    };

    let (original_start_line, original_end_line) = if suffix_part.is_empty() {
        (None, None)
    } else if let Some(after_colon) = suffix_part.strip_prefix(':') {
        let mut range_parts = after_colon.split(':');
        let s_str = range_parts.next().unwrap_or("");
        let orig_s = s_str
            .parse::<u32>()
            .map_err(|_| FastlaneError::RetraceError {
                message: format!("line {line_no}: invalid original start line '{s_str}'"),
            })?;
        let orig_e = match range_parts.next() {
            Some(e_str) if !e_str.is_empty() => {
                let parsed = e_str
                    .parse::<u32>()
                    .map_err(|_| FastlaneError::RetraceError {
                        message: format!("line {line_no}: invalid original end line '{e_str}'"),
                    })?;
                if parsed < orig_s {
                    return Err(FastlaneError::RetraceError {
                        message: format!(
                            "line {line_no}: original end line {parsed} < start line {orig_s}"
                        ),
                    });
                }
                Some(parsed)
            }
            _ => None,
        };
        if range_parts.next().is_some() {
            return Err(FastlaneError::RetraceError {
                message: format!(
                    "line {line_no}: unexpected extra ':' in original line range '{suffix_part}'"
                ),
            });
        }
        (Some(orig_s), orig_e)
    } else {
        return Err(FastlaneError::RetraceError {
            message: format!(
                "line {line_no}: unexpected trailing characters after method signature: '{suffix_part}'"
            ),
        });
    };

    Ok(MethodMapping {
        obfuscated_start_line,
        obfuscated_end_line,
        return_type,
        owner_class,
        original_name,
        arguments,
        original_start_line,
        original_end_line,
        obfuscated_name: obf_name.to_string(),
        synthesized: false,
    })
}

// ---------------------------------------------------------------------------
// Stack-Trace Deobfuscation Engine
// ---------------------------------------------------------------------------

/// Deterministically retrace a minified Android / JVM stack trace using a parsed `ProguardMapping`.
pub fn retrace_stack_trace(
    mapping: &ProguardMapping,
    stack_trace: &str,
) -> Result<RetraceReport, FastlaneError> {
    let raw_lines: Vec<&str> = stack_trace.lines().collect();
    if raw_lines.len() > MAX_STACK_TRACE_LINES {
        return Err(FastlaneError::RetraceError {
            message: format!(
                "stack trace line count {} exceeds maximum limit of {MAX_STACK_TRACE_LINES}",
                raw_lines.len()
            ),
        });
    }

    let mut out_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut frames: Vec<RetracedFrame> = Vec::new();
    let mut exception_classes_mapped = 0usize;
    let mut frames_mapped = 0usize;
    let mut inline_frames_expanded = 0usize;
    let mut ambiguous_frames = 0usize;
    let mut unmapped_frames = 0usize;

    for (idx, raw_line) in raw_lines.iter().enumerate() {
        let line = raw_line.trim_end_matches('\r');

        // 1. Check for stack frame line (`...at cls.method(file:line)`)
        if let Some(parsed_frame) = parse_stack_frame_line(line) {
            let resolved = resolve_stack_frame(mapping, &parsed_frame);
            if resolved.mapped {
                frames_mapped += 1;
                if resolved.expanded_frames.len() > 1 {
                    inline_frames_expanded += resolved.expanded_frames.len() - 1;
                }
                if resolved.ambiguous {
                    ambiguous_frames += 1;
                }

                // Primary retraced lines (innermost -> outermost)
                for rf in &resolved.expanded_frames {
                    out_lines.push(format!("{}at {}", parsed_frame.prefix, rf.format_frame()));
                }
                // Deterministic `<OR>` lines for ambiguous overloads
                for alt_chain in &resolved.ambiguous_alternatives {
                    for rf in alt_chain {
                        out_lines.push(format!(
                            "{}<OR> at {}",
                            parsed_frame.prefix,
                            rf.format_frame()
                        ));
                    }
                }
            } else {
                unmapped_frames += 1;
                out_lines.push(line.to_string());
            }

            frames.push(RetracedFrame {
                line_index: idx,
                raw_line: line.to_string(),
                obfuscated_class: parsed_frame.class_name,
                obfuscated_method: parsed_frame.method_name,
                obfuscated_file: parsed_frame.source_file,
                obfuscated_line: parsed_frame.line_number,
                mapped: resolved.mapped,
                ambiguous: resolved.ambiguous,
                expanded_frames: resolved.expanded_frames,
                ambiguous_alternatives: resolved.ambiguous_alternatives,
            });
            continue;
        }

        // 2. Check for exception header lines (`Caused by:`, `Suppressed:`, `Exception in thread`, bare class)
        if let Some((deobf_line, mapped)) = retrace_exception_line(mapping, line) {
            if mapped {
                exception_classes_mapped += 1;
            }
            out_lines.push(deobf_line);
            continue;
        }

        // 3. Passthrough (blank lines, `... 14 more`, arbitrary logs)
        out_lines.push(line.to_string());
    }

    let frames_total = frames.len();
    let retraced_trace = out_lines.join("\n");

    Ok(RetraceReport {
        retraced_trace,
        frames,
        exception_classes_mapped,
        frames_total,
        frames_mapped,
        inline_frames_expanded,
        ambiguous_frames,
        unmapped_frames,
        mapping_summary: mapping.summary(),
    })
}

struct ParsedStackFrame {
    prefix: String,
    class_name: String,
    method_name: String,
    source_file: Option<String>,
    line_number: Option<u32>,
}

struct FrameResolution {
    mapped: bool,
    ambiguous: bool,
    expanded_frames: Vec<ResolvedFrame>,
    ambiguous_alternatives: Vec<Vec<ResolvedFrame>>,
}

fn parse_stack_frame_line(line: &str) -> Option<ParsedStackFrame> {
    // Match leading whitespace + optional logcat prefix followed by "at "
    let at_idx = find_frame_at_marker(line)?;
    let prefix = line.get(..at_idx)?.to_string();
    let rest = line.get(at_idx + 3..)?.trim_end();

    let open_paren = rest.rfind('(')?;
    let close_paren = rest.rfind(')')?;
    if close_paren <= open_paren || close_paren + 1 != rest.len() {
        return None;
    }

    let target = rest.get(..open_paren)?.trim();
    let location = rest.get(open_paren + 1..close_paren)?.trim();

    // Strip optional Java 9+ module prefix (`java.base/foo.Bar.baz`)
    let target_no_mod = match target.split_once('/') {
        Some((_, after)) if !after.is_empty() => after,
        _ => target,
    };

    let (class_name, method_name) = target_no_mod.rsplit_once('.')?;
    if class_name.is_empty() || method_name.is_empty() {
        return None;
    }

    let (source_file, line_number) = if let Some((f, l_str)) = location.rsplit_once(':') {
        let parsed_line = l_str.trim().parse::<u32>().ok();
        let file = if f.trim().is_empty() {
            None
        } else {
            Some(f.trim().to_string())
        };
        (file, parsed_line)
    } else if location.is_empty() {
        (None, None)
    } else {
        (Some(location.to_string()), None)
    };

    Some(ParsedStackFrame {
        prefix,
        class_name: class_name.to_string(),
        method_name: method_name.to_string(),
        source_file,
        line_number,
    })
}

fn find_frame_at_marker(line: &str) -> Option<usize> {
    // Standard JVM stack frame: leading spaces/tabs then "at "
    let trimmed_start = line.len() - line.trim_start_matches([' ', '\t']).len();
    if line.get(trimmed_start..)?.starts_with("at ") {
        return Some(trimmed_start);
    }
    // Logcat line such as `E/AndroidRuntime( 1234): \tat a.b.c(SourceFile:12)`
    if let Some(colon_pos) = line.find(": ") {
        let after = colon_pos + 2;
        if let Some(tail) = line.get(after..) {
            let ws = tail.len() - tail.trim_start_matches([' ', '\t']).len();
            if tail.get(ws..)?.starts_with("at ") {
                return Some(after + ws);
            }
        }
    }
    None
}

fn resolve_stack_frame(mapping: &ProguardMapping, frame: &ParsedStackFrame) -> FrameResolution {
    let Some(cls) = mapping.classes_by_obfuscated.get(&frame.class_name) else {
        return FrameResolution {
            mapped: false,
            ambiguous: false,
            expanded_frames: Vec::new(),
            ambiguous_alternatives: Vec::new(),
        };
    };

    let Some(entries) = cls.methods_by_obfuscated.get(&frame.method_name) else {
        // Class is mapped even if method name was kept unchanged
        let sf = mapping
            .source_file_for_original_class(&cls.original_name, frame.source_file.as_deref());
        return FrameResolution {
            mapped: true,
            ambiguous: false,
            expanded_frames: vec![ResolvedFrame {
                class_name: cls.original_name.clone(),
                method_name: frame.method_name.clone(),
                source_file: sf,
                line_number: frame.line_number,
                return_type: None,
                arguments: Vec::new(),
                inlined: false,
                synthesized: cls.synthesized,
            }],
            ambiguous_alternatives: Vec::new(),
        };
    };

    // Group entries into candidate chains:
    // Consecutive entries with identical non-None (obf_start, obf_end) form an inline chain
    // whenever at least one entry has a single original line or an explicit inline owner class.
    let candidate_groups = group_method_candidates(entries, frame.line_number);

    if candidate_groups.is_empty() {
        // Line number did not match any specific range -> map class, preserve method & line
        let sf = mapping
            .source_file_for_original_class(&cls.original_name, frame.source_file.as_deref());
        return FrameResolution {
            mapped: true,
            ambiguous: false,
            expanded_frames: vec![ResolvedFrame {
                class_name: cls.original_name.clone(),
                method_name: frame.method_name.clone(),
                source_file: sf,
                line_number: frame.line_number,
                return_type: None,
                arguments: Vec::new(),
                inlined: false,
                synthesized: cls.synthesized,
            }],
            ambiguous_alternatives: Vec::new(),
        };
    }

    let mut resolved_chains: Vec<Vec<ResolvedFrame>> = Vec::with_capacity(candidate_groups.len());
    for group in candidate_groups {
        let chain_len = group.len();
        let mut chain = Vec::with_capacity(chain_len);
        for (pos, entry) in group.into_iter().enumerate() {
            let is_inlined = chain_len > 1 && pos + 1 < chain_len;
            let orig_class = entry
                .owner_class
                .as_deref()
                .unwrap_or(&cls.original_name)
                .to_string();
            let line_num = entry.resolve_original_line(frame.line_number, is_inlined);
            let sf = if frame.source_file.as_deref() == Some("Native Method") && line_num.is_none()
            {
                "Native Method".to_string()
            } else {
                mapping.source_file_for_original_class(&orig_class, frame.source_file.as_deref())
            };
            chain.push(ResolvedFrame {
                class_name: orig_class,
                method_name: entry.original_name.clone(),
                source_file: sf,
                line_number: line_num,
                return_type: Some(entry.return_type.clone()),
                arguments: entry.arguments.clone(),
                inlined: is_inlined,
                synthesized: entry.synthesized || cls.synthesized,
            });
        }
        // Deduplicate identical resolved chains deterministically
        if !resolved_chains.contains(&chain) {
            resolved_chains.push(chain);
        }
    }

    let ambiguous = resolved_chains.len() > 1;
    let mut iter = resolved_chains.into_iter();
    let expanded_frames = iter.next().unwrap_or_default();
    let ambiguous_alternatives: Vec<Vec<ResolvedFrame>> = iter.collect();

    FrameResolution {
        mapped: true,
        ambiguous,
        expanded_frames,
        ambiguous_alternatives,
    }
}

/// Partition matching `MethodMapping` entries into candidate frame chains.
///
/// Each element of the returned outer `Vec` is one candidate resolution (multiple candidates
/// indicate an ambiguous overload); each inner `Vec` is an inline frame stack ordered from
/// innermost frame to outermost frame.
fn group_method_candidates<'a>(
    entries: &'a [MethodMapping],
    obf_line: Option<u32>,
) -> Vec<Vec<&'a MethodMapping>> {
    // First partition all entries into raw consecutive inline/single blocks
    let mut blocks: Vec<Vec<&'a MethodMapping>> = Vec::new();
    let mut i = 0usize;
    while i < entries.len() {
        let Some(first) = entries.get(i) else {
            break;
        };
        if let (Some(s), Some(e)) = (first.obfuscated_start_line, first.obfuscated_end_line) {
            // Collect consecutive entries sharing exact same (s, e)
            let mut j = i + 1;
            while let Some(next) = entries.get(j) {
                if next.obfuscated_start_line == Some(s) && next.obfuscated_end_line == Some(e) {
                    j += 1;
                } else {
                    break;
                }
            }
            let slice = entries.get(i..j).unwrap_or(&[]);
            if slice.len() > 1 {
                let is_inline_chain = slice
                    .iter()
                    .any(|m| m.is_single_original_line() || m.owner_class.is_some());
                if is_inline_chain {
                    blocks.push(slice.iter().collect());
                } else {
                    for m in slice {
                        blocks.push(vec![m]);
                    }
                }
            } else {
                blocks.push(vec![first]);
            }
            i = j;
        } else {
            blocks.push(vec![first]);
            i += 1;
        }
    }

    // Filter blocks matching `obf_line`. Prefer ranged blocks when `obf_line` is known.
    let mut exact_ranged = Vec::new();
    let mut fallback_unranged = Vec::new();

    for block in blocks {
        let Some(first) = block.first() else {
            continue;
        };
        if !first.matches_obfuscated_line(obf_line) {
            continue;
        }
        if first.obfuscated_start_line.is_some() {
            exact_ranged.push(block);
        } else {
            fallback_unranged.push(block);
        }
    }

    if obf_line.is_some() && !exact_ranged.is_empty() {
        exact_ranged
    } else if !exact_ranged.is_empty() {
        exact_ranged.extend(fallback_unranged);
        exact_ranged
    } else {
        fallback_unranged
    }
}

fn retrace_exception_line(mapping: &ProguardMapping, line: &str) -> Option<(String, bool)> {
    // Handle optional leading whitespace + `Caused by: ` / `Suppressed: `
    let trimmed_start = line.len() - line.trim_start_matches([' ', '\t']).len();
    let indent = line.get(..trimmed_start).unwrap_or("");
    let body = line.get(trimmed_start..).unwrap_or("");

    for marker in ["Caused by: ", "Suppressed: "] {
        if let Some(after) = body.strip_prefix(marker) {
            let (cls_part, tail) = split_exception_class_and_message(after);
            if let Some(orig) = mapping.retrace_class_name(cls_part) {
                return Some((format!("{indent}{marker}{orig}{tail}"), true));
            }
            return Some((line.to_string(), false));
        }
    }

    // Handle `Exception in thread "main" a.b.c: message`
    if let Some(after_prefix) = body.strip_prefix("Exception in thread \"") {
        if let Some(end_quote) = after_prefix.find("\" ") {
            let thread_part = body.get(..("Exception in thread \"".len() + end_quote + 2))?;
            let after_thread = after_prefix.get(end_quote + 2..)?;
            let (cls_part, tail) = split_exception_class_and_message(after_thread);
            if let Some(orig) = mapping.retrace_class_name(cls_part) {
                return Some((format!("{indent}{thread_part}{orig}{tail}"), true));
            }
            return Some((line.to_string(), false));
        }
    }

    // Bare exception header: `a.b.c: Something went wrong` or `a.b.c`
    let (cls_part, tail) = split_exception_class_and_message(body);
    if let Some(orig) = mapping.retrace_class_name(cls_part) {
        return Some((format!("{indent}{orig}{tail}"), true));
    }

    None
}

fn split_exception_class_and_message(s: &str) -> (&str, &str) {
    if let Some(colon_idx) = s.find(':') {
        let cls = s.get(..colon_idx).unwrap_or("").trim();
        let rest = s.get(colon_idx..).unwrap_or("");
        (cls, rest)
    } else {
        (s.trim(), "")
    }
}

/// Derive a standard Java source filename from a fully-qualified class name (`com.foo.Bar$Baz` -> `Bar.java`).
pub fn infer_java_source_file(original_class: &str) -> String {
    let simple = original_class.rsplit('.').next().unwrap_or(original_class);
    let outer = simple.split('$').next().unwrap_or(simple);
    if outer.is_empty() {
        "SourceFile".to_string()
    } else {
        format!("{outer}.java")
    }
}

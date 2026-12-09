use crate::error::FastlaneError;
use crate::plist::{bump_semver, VersionUpdate};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum VersionCodeUpdate {
    Increment,
    Set(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GradleVersionInfo {
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub is_kotlin_dsl: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GradleBumpResult {
    pub old_version_code: Option<u64>,
    pub new_version_code: Option<u64>,
    pub old_version_name: Option<String>,
    pub new_version_name: Option<String>,
    pub content: String,
}

#[derive(Debug, Clone)]
struct CodeSpan {
    start: usize,
    end: usize,
    value: u64,
    in_default_config: bool,
}

#[derive(Debug, Clone)]
struct NameSpan {
    start: usize,
    end: usize,
    value: String,
    in_default_config: bool,
}

pub fn parse_gradle_version(src: &str) -> Result<GradleVersionInfo, FastlaneError> {
    let (codes, names, is_kts) = scan_gradle(src);
    let best_code = pick_best_code(&codes).map(|c| c.value);
    let best_name = pick_best_name(&names).map(|n| n.value.clone());
    Ok(GradleVersionInfo {
        version_code: best_code,
        version_name: best_name,
        is_kotlin_dsl: is_kts,
    })
}

pub fn bump_gradle(
    src: &str,
    version_code: Option<VersionCodeUpdate>,
    version_name: Option<VersionUpdate>,
) -> Result<GradleBumpResult, FastlaneError> {
    let (codes, names, _) = scan_gradle(src);

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut old_version_code = None;
    let mut new_version_code = None;
    let mut old_version_name = None;
    let mut new_version_name = None;

    if let Some(vc_update) = version_code {
        let span = pick_best_code(&codes).ok_or_else(|| FastlaneError::GradleError {
            message: "versionCode not found in gradle file".to_string(),
        })?;
        let next = match vc_update {
            VersionCodeUpdate::Increment => span.value.saturating_add(1),
            VersionCodeUpdate::Set(v) => v,
        };
        old_version_code = Some(span.value);
        new_version_code = Some(next);
        replacements.push((span.start, span.end, next.to_string()));
    }

    if let Some(vn_update) = version_name {
        let span = pick_best_name(&names).ok_or_else(|| FastlaneError::GradleError {
            message: "versionName not found in gradle file".to_string(),
        })?;
        let next = match vn_update {
            VersionUpdate::Bump(kind) => {
                bump_semver(&span.value, kind).map_err(|e| FastlaneError::GradleError {
                    message: e.to_string(),
                })?
            }
            VersionUpdate::Set(v) => v,
        };
        old_version_name = Some(span.value.clone());
        new_version_name = Some(next.clone());
        replacements.push((span.start, span.end, next));
    }

    replacements.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut mutated = src.to_string();
    for (start, end, replacement) in replacements {
        if start <= end
            && end <= mutated.len()
            && mutated.is_char_boundary(start)
            && mutated.is_char_boundary(end)
        {
            mutated.replace_range(start..end, &replacement);
        } else {
            return Err(FastlaneError::GradleError {
                message: "invalid replacement span in gradle file".to_string(),
            });
        }
    }

    Ok(GradleBumpResult {
        old_version_code,
        new_version_code,
        old_version_name,
        new_version_name,
        content: mutated,
    })
}

fn pick_best_code(codes: &[CodeSpan]) -> Option<&CodeSpan> {
    codes
        .iter()
        .find(|c| c.in_default_config)
        .or_else(|| codes.first())
}

fn pick_best_name(names: &[NameSpan]) -> Option<&NameSpan> {
    names
        .iter()
        .find(|n| n.in_default_config)
        .or_else(|| names.first())
}

fn scan_gradle(src: &str) -> (Vec<CodeSpan>, Vec<NameSpan>, bool) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut brace_depth = 0usize;
    let mut default_config_depth: Option<usize> = None;
    let mut expect_default_config_brace = false;
    let mut codes = Vec::new();
    let mut names = Vec::new();
    let mut saw_equals_dsl = false;

    while pos < len {
        let Some(&b) = bytes.get(pos) else {
            break;
        };

        // Line comment //
        if b == b'/' && bytes.get(pos + 1) == Some(&b'/') {
            pos += 2;
            while let Some(&c) = bytes.get(pos) {
                pos += 1;
                if c == b'\n' {
                    break;
                }
            }
            continue;
        }

        // Block comment /* ... */
        if b == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            pos += 2;
            while pos + 1 < len {
                if bytes.get(pos) == Some(&b'*') && bytes.get(pos + 1) == Some(&b'/') {
                    pos += 2;
                    break;
                }
                pos += 1;
            }
            if pos + 1 >= len {
                pos = len;
            }
            continue;
        }

        // Quoted string literal (skip outside property parsing)
        if b == b'"' || b == b'\'' {
            let quote = b;
            pos += 1;
            while let Some(&c) = bytes.get(pos) {
                if c == b'\\' {
                    pos = (pos + 2).min(len);
                    continue;
                }
                pos += 1;
                if c == quote {
                    break;
                }
            }
            continue;
        }

        if b == b'{' {
            brace_depth += 1;
            if expect_default_config_brace {
                default_config_depth = Some(brace_depth);
                expect_default_config_brace = false;
            }
            pos += 1;
            continue;
        }

        if b == b'}' {
            if default_config_depth == Some(brace_depth) {
                default_config_depth = None;
            }
            brace_depth = brace_depth.saturating_sub(1);
            pos += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let ident_start = pos;
            while let Some(&c) = bytes.get(pos) {
                if c.is_ascii_alphanumeric() || c == b'_' {
                    pos += 1;
                } else {
                    break;
                }
            }
            let ident = src.get(ident_start..pos).unwrap_or("");

            if ident == "defaultConfig" {
                expect_default_config_brace = true;
                continue;
            }
            expect_default_config_brace = false;

            let in_dc = default_config_depth.is_some_and(|d| brace_depth == d);

            if ident == "versionCode" {
                let mut p = skip_inline_ws(bytes, pos);
                let mut used_eq = false;
                if bytes.get(p) == Some(&b'=') {
                    used_eq = true;
                    p = skip_inline_ws(bytes, p + 1);
                }
                // Optional parens e.g. versionCode(42)
                let had_paren = if bytes.get(p) == Some(&b'(') {
                    p = skip_inline_ws(bytes, p + 1);
                    true
                } else {
                    false
                };
                let num_start = p;
                while let Some(&c) = bytes.get(p) {
                    if c.is_ascii_digit() {
                        p += 1;
                    } else {
                        break;
                    }
                }
                if p > num_start {
                    if let Some(raw_num) = src.get(num_start..p) {
                        if let Ok(val) = raw_num.parse::<u64>() {
                            if used_eq {
                                saw_equals_dsl = true;
                            }
                            codes.push(CodeSpan {
                                start: num_start,
                                end: p,
                                value: val,
                                in_default_config: in_dc,
                            });
                            pos = if had_paren && bytes.get(p) == Some(&b')') {
                                p + 1
                            } else {
                                p
                            };
                            continue;
                        }
                    }
                }
            } else if ident == "versionName" {
                let mut p = skip_inline_ws(bytes, pos);
                let mut used_eq = false;
                if bytes.get(p) == Some(&b'=') {
                    used_eq = true;
                    p = skip_inline_ws(bytes, p + 1);
                }
                if bytes.get(p) == Some(&b'(') {
                    p = skip_inline_ws(bytes, p + 1);
                }
                if let Some(&q) = bytes.get(p) {
                    if q == b'"' || q == b'\'' {
                        let inner_start = p + 1;
                        p += 1;
                        let mut found_close = false;
                        while let Some(&c) = bytes.get(p) {
                            if c == b'\\' {
                                p = (p + 2).min(len);
                                continue;
                            }
                            if c == q {
                                found_close = true;
                                break;
                            }
                            p += 1;
                        }
                        if found_close {
                            let inner_end = p;
                            if let Some(val_str) = src.get(inner_start..inner_end) {
                                if used_eq {
                                    saw_equals_dsl = true;
                                }
                                names.push(NameSpan {
                                    start: inner_start,
                                    end: inner_end,
                                    value: val_str.to_string(),
                                    in_default_config: in_dc,
                                });
                                pos = inner_end + 1;
                                continue;
                            }
                        }
                    }
                }
            }
            continue;
        }

        if !b.is_ascii_whitespace() {
            expect_default_config_brace = false;
        }
        pos += 1;
    }

    let is_kts = saw_equals_dsl || src.contains("plugins {") && src.contains("kotlin(");
    (codes, names, is_kts)
}

fn skip_inline_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if b == b' ' || b == b'\t' {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

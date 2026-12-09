use crate::error::FastlaneError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum VersionBumpKind {
    Patch,
    Minor,
    Major,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum BuildNumberUpdate {
    Increment,
    Set(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum VersionUpdate {
    Bump(VersionBumpKind),
    Set(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PlistValue {
    String(String),
    Integer(i64),
    Real(String),
    Bool(bool),
    Date(String),
    Data(String),
    Array(Vec<PlistValue>),
    Dict(BTreeMap<String, PlistValue>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlistBumpResult {
    pub old_build_number: Option<String>,
    pub new_build_number: Option<String>,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub content: String,
}

#[derive(Debug, Clone)]
struct KeyValueSpan {
    value_inner_start: usize,
    value_inner_end: usize,
    raw_value: String,
}

pub fn bump_semver(current: &str, kind: VersionBumpKind) -> Result<String, FastlaneError> {
    let trimmed = current.trim();
    if trimmed.is_empty() {
        return Err(FastlaneError::PlistError {
            message: "cannot bump empty version string".to_string(),
        });
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(FastlaneError::PlistError {
            message: format!("invalid semver version '{trimmed}'"),
        });
    }
    let mut nums: Vec<u64> = Vec::with_capacity(parts.len());
    for part in &parts {
        let n = part.parse::<u64>().map_err(|_| FastlaneError::PlistError {
            message: format!("non-numeric version segment '{part}' in '{trimmed}'"),
        })?;
        nums.push(n);
    }

    while nums.len() < 3 {
        nums.push(0);
    }

    match kind {
        VersionBumpKind::Major => {
            if let Some(first) = nums.get_mut(0) {
                *first = first.saturating_add(1);
            }
            for item in nums.iter_mut().skip(1) {
                *item = 0;
            }
        }
        VersionBumpKind::Minor => {
            if let Some(second) = nums.get_mut(1) {
                *second = second.saturating_add(1);
            }
            for item in nums.iter_mut().skip(2) {
                *item = 0;
            }
        }
        VersionBumpKind::Patch => {
            if let Some(third) = nums.get_mut(2) {
                *third = third.saturating_add(1);
            }
            for item in nums.iter_mut().skip(3) {
                *item = 0;
            }
        }
    }

    let rendered: Vec<String> = nums.iter().map(u64::to_string).collect();
    Ok(rendered.join("."))
}

pub fn increment_build_string(current: &str) -> Result<String, FastlaneError> {
    let trimmed = current.trim();
    if trimmed.is_empty() {
        return Err(FastlaneError::PlistError {
            message: "empty build number".to_string(),
        });
    }
    if let Ok(n) = trimmed.parse::<u64>() {
        return Ok(n.saturating_add(1).to_string());
    }
    // Support dot-separated build numbers like "1.2.42" -> "1.2.43"
    if let Some((prefix, last)) = trimmed.rsplit_once('.') {
        if let Ok(n) = last.parse::<u64>() {
            return Ok(format!("{prefix}.{}", n.saturating_add(1)));
        }
    }
    Err(FastlaneError::PlistError {
        message: format!("build number '{trimmed}' is not numeric"),
    })
}

pub fn parse_plist_top_level(xml: &str) -> Result<BTreeMap<String, String>, FastlaneError> {
    let spans = scan_top_level_key_spans(xml)?;
    let mut out = BTreeMap::new();
    for (k, v) in spans {
        out.insert(k, unescape_xml(&v.raw_value));
    }
    Ok(out)
}

pub fn get_plist_string(xml: &str, key: &str) -> Result<Option<String>, FastlaneError> {
    let map = parse_plist_top_level(xml)?;
    Ok(map.get(key).cloned())
}

pub fn bump_plist(
    xml: &str,
    build_number: Option<BuildNumberUpdate>,
    version: Option<VersionUpdate>,
) -> Result<PlistBumpResult, FastlaneError> {
    let spans = scan_top_level_key_spans(xml)?;

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut old_build_number = None;
    let mut new_build_number = None;
    let mut old_version = None;
    let mut new_version = None;

    if let Some(bn_update) = build_number {
        let span = spans
            .get("CFBundleVersion")
            .ok_or_else(|| FastlaneError::PlistError {
                message: "top-level key 'CFBundleVersion' not found in Info.plist".to_string(),
            })?;
        let current = unescape_xml(&span.raw_value);
        let next = match bn_update {
            BuildNumberUpdate::Increment => increment_build_string(&current)?,
            BuildNumberUpdate::Set(v) => v,
        };
        old_build_number = Some(current);
        new_build_number = Some(next.clone());
        replacements.push((
            span.value_inner_start,
            span.value_inner_end,
            escape_xml(&next),
        ));
    }

    if let Some(ver_update) = version {
        let span =
            spans
                .get("CFBundleShortVersionString")
                .ok_or_else(|| FastlaneError::PlistError {
                    message: "top-level key 'CFBundleShortVersionString' not found in Info.plist"
                        .to_string(),
                })?;
        let current = unescape_xml(&span.raw_value);
        let next = match ver_update {
            VersionUpdate::Bump(kind) => bump_semver(&current, kind)?,
            VersionUpdate::Set(v) => v,
        };
        old_version = Some(current);
        new_version = Some(next.clone());
        replacements.push((
            span.value_inner_start,
            span.value_inner_end,
            escape_xml(&next),
        ));
    }

    // Apply surgical replacements in descending byte-offset order so earlier offsets remain valid
    replacements.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut mutated = xml.to_string();
    for (start, end, replacement) in replacements {
        if start <= end
            && end <= mutated.len()
            && mutated.is_char_boundary(start)
            && mutated.is_char_boundary(end)
        {
            mutated.replace_range(start..end, &replacement);
        } else {
            return Err(FastlaneError::PlistError {
                message: "invalid replacement span in Info.plist".to_string(),
            });
        }
    }

    Ok(PlistBumpResult {
        old_build_number,
        new_build_number,
        old_version,
        new_version,
        content: mutated,
    })
}

fn scan_top_level_key_spans(xml: &str) -> Result<BTreeMap<String, KeyValueSpan>, FastlaneError> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut in_plist = false;
    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;
    let mut found_root_dict = false;
    let mut pending_key: Option<String> = None;
    let mut spans = BTreeMap::new();

    while pos < len {
        // Find next '<'
        let Some(rel_lt) = xml.get(pos..).and_then(|s| s.find('<')) else {
            break;
        };
        pos += rel_lt;

        // XML comment <!-- ... -->
        if xml.get(pos..).is_some_and(|s| s.starts_with("<!--")) {
            let Some(rel_end) = xml.get(pos + 4..).and_then(|s| s.find("-->")) else {
                return Err(FastlaneError::PlistError {
                    message: "unterminated XML comment".to_string(),
                });
            };
            pos = pos + 4 + rel_end + 3;
            continue;
        }

        // XML processing instruction <? ... ?>
        if xml.get(pos..).is_some_and(|s| s.starts_with("<?")) {
            let Some(rel_end) = xml.get(pos + 2..).and_then(|s| s.find("?>")) else {
                return Err(FastlaneError::PlistError {
                    message: "unterminated XML processing instruction".to_string(),
                });
            };
            pos = pos + 2 + rel_end + 2;
            continue;
        }

        // XML DOCTYPE / declaration <! ... >
        if xml.get(pos..).is_some_and(|s| s.starts_with("<!")) {
            let Some(rel_end) = xml.get(pos + 2..).and_then(|s| s.find('>')) else {
                return Err(FastlaneError::PlistError {
                    message: "unterminated XML declaration".to_string(),
                });
            };
            pos = pos + 2 + rel_end + 1;
            continue;
        }

        // Regular tag <...>
        let Some(rel_gt) = xml.get(pos..).and_then(|s| s.find('>')) else {
            return Err(FastlaneError::PlistError {
                message: "unterminated XML tag".to_string(),
            });
        };
        let tag_end = pos + rel_gt + 1;
        let tag_inner = xml.get(pos + 1..pos + rel_gt).unwrap_or("").trim();
        let is_closing = tag_inner.starts_with('/');
        let is_self_closing = tag_inner.ends_with('/');
        let tag_name = tag_inner
            .trim_start_matches('/')
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");

        pos = tag_end;

        if tag_name == "plist" {
            in_plist = !is_closing;
            continue;
        }
        if !in_plist {
            continue;
        }

        if tag_name == "dict" {
            if is_closing {
                dict_depth = dict_depth.saturating_sub(1);
                pending_key = None;
            } else if !is_self_closing {
                dict_depth += 1;
                if dict_depth == 1 {
                    found_root_dict = true;
                } else if dict_depth == 2 && array_depth == 0 {
                    // Pending key mapped to a nested dict; clear pending key
                    pending_key = None;
                }
            } else if dict_depth == 1 && array_depth == 0 {
                pending_key = None;
            }
            continue;
        }

        if tag_name == "array" {
            if is_closing {
                array_depth = array_depth.saturating_sub(1);
            } else if !is_self_closing {
                if dict_depth == 1 && array_depth == 0 {
                    pending_key = None;
                }
                array_depth += 1;
            } else if dict_depth == 1 && array_depth == 0 {
                pending_key = None;
            }
            continue;
        }

        // Only capture top-level keys inside the root <dict>
        if dict_depth == 1 && array_depth == 0 && !is_closing {
            if tag_name == "key" {
                let close_tag = "</key>";
                let Some(rel_close) = xml.get(pos..).and_then(|s| s.find(close_tag)) else {
                    return Err(FastlaneError::PlistError {
                        message: "unterminated <key> tag".to_string(),
                    });
                };
                let key_text = xml.get(pos..pos + rel_close).unwrap_or("").trim();
                pending_key = Some(unescape_xml(key_text));
                pos += rel_close + close_tag.len();
            } else if let Some(key_name) = pending_key.take() {
                if is_self_closing {
                    // e.g. <true/> or <false/>
                    let val = tag_name.to_string();
                    spans.insert(
                        key_name,
                        KeyValueSpan {
                            value_inner_start: pos,
                            value_inner_end: pos,
                            raw_value: val,
                        },
                    );
                } else {
                    let close_tag = format!("</{tag_name}>");
                    let Some(rel_close) = xml.get(pos..).and_then(|s| s.find(&close_tag)) else {
                        return Err(FastlaneError::PlistError {
                            message: format!("unterminated <{tag_name}> tag"),
                        });
                    };
                    let val_start = pos;
                    let val_end = pos + rel_close;
                    let raw = xml.get(val_start..val_end).unwrap_or("").to_string();
                    spans.insert(
                        key_name,
                        KeyValueSpan {
                            value_inner_start: val_start,
                            value_inner_end: val_end,
                            raw_value: raw,
                        },
                    );
                    pos = val_end + close_tag.len();
                }
            }
        }
    }

    if !found_root_dict {
        return Err(FastlaneError::PlistError {
            message: "invalid Info.plist: missing <plist><dict> root element".to_string(),
        });
    }

    Ok(spans)
}

fn unescape_xml(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

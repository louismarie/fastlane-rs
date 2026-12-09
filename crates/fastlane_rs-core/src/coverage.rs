use crate::ci_helpers::{
    format_ci_annotations, format_gitlab_code_quality_json, AnnotationSeverity, CiAnnotation,
    CiProvider,
};
use crate::error::FastlaneError;
use crate::redact::SecretRedactor;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CoverageFormat {
    Lcov,
    Cobertura,
    Jacoco,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileCoverage {
    pub path: String,
    pub lines_covered: usize,
    pub lines_valid: usize,
    pub line_rate_pct_x100: u64,
    pub branches_covered: usize,
    pub branches_valid: usize,
    pub branch_rate_pct_x100: u64,
    pub functions_covered: usize,
    pub functions_valid: usize,
    pub function_rate_pct_x100: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncovered_lines: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageReport {
    pub formats: Vec<CoverageFormat>,
    pub files: Vec<FileCoverage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_files: Vec<String>,
    pub lines_covered: usize,
    pub lines_valid: usize,
    pub line_rate_pct_x100: u64,
    pub branches_covered: usize,
    pub branches_valid: usize,
    pub branch_rate_pct_x100: u64,
    pub functions_covered: usize,
    pub functions_valid: usize,
    pub function_rate_pct_x100: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageGateOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_line_coverage_pct_x100: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_branch_coverage_pct_x100: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_function_coverage_pct_x100: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_file_coverage_pct_x100: Option<u64>,
    /// Glob pattern -> minimum line coverage percentage * 100 (e.g. `src/payments/*` -> 9500).
    #[serde(default)]
    pub per_file_thresholds: BTreeMap<String, u64>,
    /// Glob patterns for files to exclude from coverage aggregation and threshold checks.
    #[serde(default)]
    pub ignore_globs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageViolation {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub actual_pct_x100: u64,
    pub required_pct_x100: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageGateReport {
    pub passed: bool,
    pub report: CoverageReport,
    pub violations: Vec<CoverageViolation>,
}

/// Convert a percentage string like `"82.5"` or `"90"` to integer `pct * 100` (e.g. `8250`).
pub fn parse_coverage_pct_x100(raw: &str) -> Result<u64, FastlaneError> {
    let trimmed = raw.trim().trim_end_matches('%');
    let val = trimmed
        .parse::<f64>()
        .map_err(|_| FastlaneError::CoverageError {
            message: format!("invalid coverage percentage '{raw}'"),
        })?;
    if !val.is_finite() || !(0.0..=100.0).contains(&val) {
        return Err(FastlaneError::CoverageError {
            message: format!("coverage percentage must be within 0..=100, got '{raw}'"),
        });
    }
    Ok((val * 100.0).round() as u64)
}

/// Format an integer `pct * 100` value as `"XX.XX%"`.
pub fn format_pct_x100(pct_x100: u64) -> String {
    format!("{}.{:02}%", pct_x100 / 100, pct_x100 % 100)
}

fn rate_pct_x100(covered: usize, valid: usize) -> u64 {
    if valid == 0 {
        10_000
    } else {
        ((covered as u64).saturating_mul(10_000)) / (valid as u64)
    }
}

/// Auto-detect whether a coverage payload is LCOV, JaCoCo XML, or Cobertura XML.
pub fn detect_coverage_format(input: &str) -> Result<CoverageFormat, FastlaneError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(FastlaneError::CoverageError {
            message: "empty coverage report input".to_string(),
        });
    }

    // Check XML formats first
    if trimmed.starts_with('<') || trimmed.contains("<coverage") || trimmed.contains("<report") {
        if trimmed.contains("<report")
            && (trimmed.contains("<counter")
                || trimmed.contains("<sourcefile")
                || trimmed.contains("JACOCO")
                || trimmed.contains("jacoco"))
        {
            return Ok(CoverageFormat::Jacoco);
        }
        if trimmed.contains("<coverage") {
            return Ok(CoverageFormat::Cobertura);
        }
    }

    // Check LCOV markers (`SF:`, `TN:`, `DA:`, `end_of_record`)
    for line in trimmed.lines() {
        let l = line.trim();
        if l.starts_with("SF:") || l == "end_of_record" || l.starts_with("TN:") {
            return Ok(CoverageFormat::Lcov);
        }
    }

    Err(FastlaneError::CoverageError {
        message: "unable to detect coverage format (expected LCOV, Cobertura XML, or JaCoCo XML)"
            .to_string(),
    })
}

/// Auto-detect and parse an LCOV, Cobertura XML, or JaCoCo XML coverage report.
pub fn parse_coverage_auto(input: &str) -> Result<CoverageReport, FastlaneError> {
    match detect_coverage_format(input)? {
        CoverageFormat::Lcov => parse_lcov(input),
        CoverageFormat::Cobertura => parse_cobertura_coverage(input),
        CoverageFormat::Jacoco => parse_jacoco_xml(input),
    }
}

/// Parse a coverage report using an explicit format.
pub fn parse_coverage_with_format(
    format: CoverageFormat,
    input: &str,
) -> Result<CoverageReport, FastlaneError> {
    match format {
        CoverageFormat::Lcov => parse_lcov(input),
        CoverageFormat::Cobertura => parse_cobertura_coverage(input),
        CoverageFormat::Jacoco => parse_jacoco_xml(input),
    }
}

#[derive(Debug, Default)]
struct LcovFileAccum {
    lines: BTreeMap<u32, u64>,
    summary_lf: usize,
    summary_lh: usize,
    branches: BTreeMap<(u32, String, String), u64>,
    summary_brf: usize,
    summary_brh: usize,
    functions: BTreeMap<String, u64>,
    summary_fnf: usize,
    summary_fnh: usize,
}

/// Parse an LCOV (`lcov.info`) coverage report into a deterministic `CoverageReport`.
/// Supports `SF`, `FN`, `FNDA`, `FNF`, `FNH`, `DA`, `LF`, `LH`, `BRDA`, `BRF`, `BRH`, `end_of_record`,
/// and accurately merges repeated `SF:` sections for the same source file.
pub fn parse_lcov(input: &str) -> Result<CoverageReport, FastlaneError> {
    let mut files_acc: BTreeMap<String, LcovFileAccum> = BTreeMap::new();
    let mut current_path: Option<String> = None;
    let mut saw_lcov_marker = false;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("TN:") {
            saw_lcov_marker = true;
            continue;
        }
        if let Some(sf) = line.strip_prefix("SF:") {
            saw_lcov_marker = true;
            let norm = normalize_rel_path(sf.trim());
            if !norm.is_empty() {
                files_acc.entry(norm.clone()).or_default();
                current_path = Some(norm);
            }
            continue;
        }
        if line == "end_of_record" {
            saw_lcov_marker = true;
            current_path = None;
            continue;
        }

        let Some(ref path) = current_path else {
            continue;
        };
        let entry = files_acc.entry(path.clone()).or_default();

        if let Some(da) = line.strip_prefix("DA:") {
            // DA:<line>,<hits>[,<checksum>]
            let mut parts = da.split(',');
            if let (Some(ln_s), Some(hits_s)) = (parts.next(), parts.next()) {
                if let (Ok(ln), Ok(hits)) =
                    (ln_s.trim().parse::<u32>(), hits_s.trim().parse::<u64>())
                {
                    let slot = entry.lines.entry(ln).or_insert(0);
                    *slot = slot.saturating_add(hits);
                }
            }
        } else if let Some(lf) = line.strip_prefix("LF:") {
            if let Ok(v) = lf.trim().parse::<usize>() {
                entry.summary_lf = entry.summary_lf.max(v);
            }
        } else if let Some(lh) = line.strip_prefix("LH:") {
            if let Ok(v) = lh.trim().parse::<usize>() {
                entry.summary_lh = entry.summary_lh.max(v);
            }
        } else if let Some(fn_decl) = line.strip_prefix("FN:") {
            // FN:<line>,<fn_name>
            if let Some((_, name)) = fn_decl.split_once(',') {
                let clean = name.trim().to_string();
                if !clean.is_empty() {
                    entry.functions.entry(clean).or_insert(0);
                }
            }
        } else if let Some(fnda) = line.strip_prefix("FNDA:") {
            // FNDA:<hits>,<fn_name>
            if let Some((hits_s, name)) = fnda.split_once(',') {
                if let Ok(hits) = hits_s.trim().parse::<u64>() {
                    let clean = name.trim().to_string();
                    if !clean.is_empty() {
                        let slot = entry.functions.entry(clean).or_insert(0);
                        *slot = slot.saturating_add(hits);
                    }
                }
            }
        } else if let Some(fnf) = line.strip_prefix("FNF:") {
            if let Ok(v) = fnf.trim().parse::<usize>() {
                entry.summary_fnf = entry.summary_fnf.max(v);
            }
        } else if let Some(fnh) = line.strip_prefix("FNH:") {
            if let Ok(v) = fnh.trim().parse::<usize>() {
                entry.summary_fnh = entry.summary_fnh.max(v);
            }
        } else if let Some(brda) = line.strip_prefix("BRDA:") {
            // BRDA:<line>,<block>,<branch>,<taken|->
            let mut parts = brda.split(',');
            if let (Some(ln_s), Some(blk), Some(br), Some(taken_s)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            {
                if let Ok(ln) = ln_s.trim().parse::<u32>() {
                    let taken = if taken_s.trim() == "-" {
                        0
                    } else {
                        taken_s.trim().parse::<u64>().unwrap_or(0)
                    };
                    let key = (ln, blk.trim().to_string(), br.trim().to_string());
                    let slot = entry.branches.entry(key).or_insert(0);
                    *slot = slot.saturating_add(taken);
                }
            }
        } else if let Some(brf) = line.strip_prefix("BRF:") {
            if let Ok(v) = brf.trim().parse::<usize>() {
                entry.summary_brf = entry.summary_brf.max(v);
            }
        } else if let Some(brh) = line.strip_prefix("BRH:") {
            if let Ok(v) = brh.trim().parse::<usize>() {
                entry.summary_brh = entry.summary_brh.max(v);
            }
        }
    }

    if !saw_lcov_marker {
        return Err(FastlaneError::CoverageError {
            message: "invalid LCOV report: missing SF: or end_of_record records".to_string(),
        });
    }

    let mut files = Vec::new();
    for (path, acc) in files_acc {
        let (lines_covered, lines_valid, uncovered_lines) = if !acc.lines.is_empty() {
            let valid = acc.lines.len();
            let mut covered = 0usize;
            let mut uncovered = Vec::new();
            for (ln, hits) in &acc.lines {
                if *hits > 0 {
                    covered += 1;
                } else {
                    uncovered.push(*ln);
                }
            }
            (covered, valid, uncovered)
        } else {
            (
                acc.summary_lh.min(acc.summary_lf),
                acc.summary_lf,
                Vec::new(),
            )
        };

        let (branches_covered, branches_valid) = if !acc.branches.is_empty() {
            let valid = acc.branches.len();
            let covered = acc.branches.values().filter(|&&h| h > 0).count();
            (covered, valid)
        } else {
            (acc.summary_brh.min(acc.summary_brf), acc.summary_brf)
        };

        let (functions_covered, functions_valid) = if !acc.functions.is_empty() {
            let valid = acc.functions.len();
            let covered = acc.functions.values().filter(|&&h| h > 0).count();
            (covered, valid)
        } else {
            (acc.summary_fnh.min(acc.summary_fnf), acc.summary_fnf)
        };

        files.push(FileCoverage {
            path,
            lines_covered,
            lines_valid,
            line_rate_pct_x100: rate_pct_x100(lines_covered, lines_valid),
            branches_covered,
            branches_valid,
            branch_rate_pct_x100: rate_pct_x100(branches_covered, branches_valid),
            functions_covered,
            functions_valid,
            function_rate_pct_x100: rate_pct_x100(functions_covered, functions_valid),
            uncovered_lines,
        });
    }

    Ok(build_coverage_report(
        vec![CoverageFormat::Lcov],
        files,
        Vec::new(),
    ))
}

#[derive(Debug, Default)]
struct CoberturaFileAccum {
    lines: BTreeMap<u32, u64>,
    branches: BTreeMap<u32, (usize, usize)>,
    functions_covered: usize,
    functions_valid: usize,
}

/// Parse a Cobertura XML report with full per-file line, branch (`condition-coverage`),
/// and method/function coverage metrics.
pub fn parse_cobertura_coverage(xml: &str) -> Result<CoverageReport, FastlaneError> {
    let cov_start = xml
        .find("<coverage")
        .ok_or_else(|| FastlaneError::CoverageError {
            message: "Cobertura XML missing <coverage> root element".to_string(),
        })?;
    let cov_tail = xml.get(cov_start..).unwrap_or("");
    let cov_end = cov_tail
        .find('>')
        .ok_or_else(|| FastlaneError::CoverageError {
            message: "unterminated <coverage> opening tag".to_string(),
        })?;

    let mut files_acc: BTreeMap<String, CoberturaFileAccum> = BTreeMap::new();
    let mut current_pkg: Option<String> = None;
    let mut current_file: Option<String> = None;
    let mut in_method = false;
    let mut current_method_hit = false;

    let mut pos = cov_start + cov_end + 1;
    while let Some(rel_lt) = xml.get(pos..).and_then(|s| s.find('<')) {
        let start = pos + rel_lt;
        let Some(rel_gt) = xml.get(start..).and_then(|s| s.find('>')) else {
            break;
        };
        let end = start + rel_gt + 1;
        let tag = xml.get(start..end).unwrap_or("");
        pos = end;

        if tag.starts_with("<package ") {
            current_pkg = extract_xml_attr(tag, "name");
        } else if tag.starts_with("</package") {
            current_pkg = None;
        } else if tag.starts_with("<class ") {
            let raw_name = extract_xml_attr(tag, "filename")
                .or_else(|| extract_xml_attr(tag, "name"))
                .unwrap_or_else(|| current_pkg.clone().unwrap_or_else(|| "default".to_string()));
            let norm = normalize_rel_path(&raw_name);
            files_acc.entry(norm.clone()).or_default();
            current_file = Some(norm);
        } else if tag.starts_with("</class") {
            current_file = None;
        } else if tag.starts_with("<method ") {
            let self_closing = tag.ends_with("/>");
            let line_rate = extract_xml_attr(tag, "line-rate")
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            let hit = line_rate > 0.0;
            if self_closing {
                if let Some(ref file_key) = current_file {
                    let entry = files_acc.entry(file_key.clone()).or_default();
                    entry.functions_valid += 1;
                    if hit {
                        entry.functions_covered += 1;
                    }
                }
            } else {
                in_method = true;
                current_method_hit = hit;
            }
        } else if tag.starts_with("</method") {
            if in_method {
                if let Some(ref file_key) = current_file {
                    let entry = files_acc.entry(file_key.clone()).or_default();
                    entry.functions_valid += 1;
                    if current_method_hit {
                        entry.functions_covered += 1;
                    }
                }
                in_method = false;
                current_method_hit = false;
            }
        } else if tag.starts_with("<line ") {
            let file_key = current_file
                .clone()
                .or_else(|| current_pkg.clone())
                .unwrap_or_else(|| "default".to_string());
            let entry = files_acc.entry(file_key).or_default();
            let line_no = extract_xml_attr(tag, "number")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let hits = extract_xml_attr(tag, "hits")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            if in_method && hits > 0 {
                current_method_hit = true;
            }
            if line_no > 0 {
                let slot = entry.lines.entry(line_no).or_insert(0);
                *slot = (*slot).max(hits);
            }
            if extract_xml_attr(tag, "branch").as_deref() == Some("true") {
                if let Some(cond) = extract_xml_attr(tag, "condition-coverage") {
                    if let Some((bc, bv)) = parse_condition_coverage(&cond) {
                        let br_entry = entry.branches.entry(line_no).or_insert((0, 0));
                        br_entry.0 = br_entry.0.max(bc);
                        br_entry.1 = br_entry.1.max(bv);
                    }
                }
            }
        }
    }

    let mut files = Vec::new();
    for (path, acc) in files_acc {
        let lines_valid = acc.lines.len();
        let mut lines_covered = 0usize;
        let mut uncovered_lines = Vec::new();
        for (ln, hits) in &acc.lines {
            if *hits > 0 {
                lines_covered += 1;
            } else {
                uncovered_lines.push(*ln);
            }
        }
        let mut branches_covered = 0usize;
        let mut branches_valid = 0usize;
        for (bc, bv) in acc.branches.values() {
            branches_covered += *bc;
            branches_valid += *bv;
        }
        files.push(FileCoverage {
            path,
            lines_covered,
            lines_valid,
            line_rate_pct_x100: rate_pct_x100(lines_covered, lines_valid),
            branches_covered,
            branches_valid,
            branch_rate_pct_x100: rate_pct_x100(branches_covered, branches_valid),
            functions_covered: acc.functions_covered,
            functions_valid: acc.functions_valid,
            function_rate_pct_x100: rate_pct_x100(acc.functions_covered, acc.functions_valid),
            uncovered_lines,
        });
    }

    Ok(build_coverage_report(
        vec![CoverageFormat::Cobertura],
        files,
        Vec::new(),
    ))
}

#[derive(Debug, Default)]
struct JacocoFileAccum {
    lines_covered: usize,
    lines_valid: usize,
    branches_covered: usize,
    branches_valid: usize,
    functions_covered: usize,
    functions_valid: usize,
    has_line_counter: bool,
    has_branch_counter: bool,
    line_elems_covered: usize,
    line_elems_valid: usize,
    branch_elems_covered: usize,
    branch_elems_valid: usize,
    uncovered_lines: BTreeSet<u32>,
}

/// Parse a JaCoCo XML coverage report (`<report><package><sourcefile><line .../><counter .../>`)
/// into a deterministic `CoverageReport` with per-file line, branch, and method metrics.
pub fn parse_jacoco_xml(xml: &str) -> Result<CoverageReport, FastlaneError> {
    let rep_start = xml
        .find("<report")
        .ok_or_else(|| FastlaneError::CoverageError {
            message: "JaCoCo XML missing <report> root element".to_string(),
        })?;
    let rep_tail = xml.get(rep_start..).unwrap_or("");
    let rep_end = rep_tail
        .find('>')
        .ok_or_else(|| FastlaneError::CoverageError {
            message: "unterminated <report> opening tag".to_string(),
        })?;

    let mut sourcefiles: BTreeMap<String, JacocoFileAccum> = BTreeMap::new();
    let mut class_fallback: BTreeMap<String, JacocoFileAccum> = BTreeMap::new();
    let mut current_pkg: Option<String> = None;
    let mut current_sourcefile: Option<String> = None;
    let mut current_class: Option<String> = None;
    let mut in_method = false;

    let mut pos = rep_start + rep_end + 1;
    while let Some(rel_lt) = xml.get(pos..).and_then(|s| s.find('<')) {
        let start = pos + rel_lt;
        let Some(rel_gt) = xml.get(start..).and_then(|s| s.find('>')) else {
            break;
        };
        let end = start + rel_gt + 1;
        let tag = xml.get(start..end).unwrap_or("");
        pos = end;

        if tag.starts_with("<package ") {
            current_pkg = extract_xml_attr(tag, "name");
        } else if tag.starts_with("</package") {
            current_pkg = None;
        } else if tag.starts_with("<sourcefile ") {
            if let Some(sf_name) = extract_xml_attr(tag, "name") {
                let full_path = match &current_pkg {
                    Some(pkg) if !pkg.is_empty() => normalize_rel_path(&format!("{pkg}/{sf_name}")),
                    _ => normalize_rel_path(&sf_name),
                };
                sourcefiles.entry(full_path.clone()).or_default();
                current_sourcefile = Some(full_path);
            }
        } else if tag.starts_with("</sourcefile") {
            current_sourcefile = None;
        } else if tag.starts_with("<class ") {
            let name = extract_xml_attr(tag, "sourcefilename")
                .map(|sf| match &current_pkg {
                    Some(pkg) if !pkg.is_empty() => format!("{pkg}/{sf}"),
                    _ => sf,
                })
                .or_else(|| extract_xml_attr(tag, "name"))
                .unwrap_or_else(|| "UnknownClass".to_string());
            let full_path = normalize_rel_path(&name);
            class_fallback.entry(full_path.clone()).or_default();
            current_class = Some(full_path);
        } else if tag.starts_with("</class") {
            current_class = None;
            in_method = false;
        } else if tag.starts_with("<method ") && !tag.ends_with("/>") {
            in_method = true;
        } else if tag.starts_with("</method") {
            in_method = false;
        } else if tag.starts_with("<line ") {
            if let Some(ref sf_path) = current_sourcefile {
                let entry = sourcefiles.entry(sf_path.clone()).or_default();
                let nr = extract_xml_attr(tag, "nr")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let mi = extract_xml_attr(tag, "mi")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let ci = extract_xml_attr(tag, "ci")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let mb = extract_xml_attr(tag, "mb")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let cb = extract_xml_attr(tag, "cb")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                if ci > 0 || mi > 0 {
                    entry.line_elems_valid += 1;
                    if ci > 0 {
                        entry.line_elems_covered += 1;
                    } else if nr > 0 {
                        entry.uncovered_lines.insert(nr);
                    }
                }
                if cb > 0 || mb > 0 {
                    entry.branch_elems_covered += cb;
                    entry.branch_elems_valid += cb + mb;
                }
            }
        } else if tag.starts_with("<counter ") {
            let ctype = extract_xml_attr(tag, "type").unwrap_or_default();
            let missed = extract_xml_attr(tag, "missed")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let covered = extract_xml_attr(tag, "covered")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);

            if let Some(ref sf_path) = current_sourcefile {
                let entry = sourcefiles.entry(sf_path.clone()).or_default();
                apply_jacoco_counter(entry, &ctype, covered, missed);
            } else if let Some(ref cls_path) = current_class {
                if !in_method {
                    let entry = class_fallback.entry(cls_path.clone()).or_default();
                    apply_jacoco_counter(entry, &ctype, covered, missed);
                }
            }
        }
    }

    let chosen = if !sourcefiles.is_empty() {
        sourcefiles
    } else if !class_fallback.is_empty() {
        class_fallback
    } else {
        return Err(FastlaneError::CoverageError {
            message: "JaCoCo XML contains no <sourcefile> or <class> coverage entries".to_string(),
        });
    };

    let mut files = Vec::new();
    for (path, acc) in chosen {
        let (lines_covered, lines_valid) = if acc.has_line_counter {
            (acc.lines_covered, acc.lines_valid)
        } else {
            (acc.line_elems_covered, acc.line_elems_valid)
        };
        let (branches_covered, branches_valid) = if acc.has_branch_counter {
            (acc.branches_covered, acc.branches_valid)
        } else {
            (acc.branch_elems_covered, acc.branch_elems_valid)
        };

        files.push(FileCoverage {
            path,
            lines_covered,
            lines_valid,
            line_rate_pct_x100: rate_pct_x100(lines_covered, lines_valid),
            branches_covered,
            branches_valid,
            branch_rate_pct_x100: rate_pct_x100(branches_covered, branches_valid),
            functions_covered: acc.functions_covered,
            functions_valid: acc.functions_valid,
            function_rate_pct_x100: rate_pct_x100(acc.functions_covered, acc.functions_valid),
            uncovered_lines: acc.uncovered_lines.into_iter().collect(),
        });
    }

    Ok(build_coverage_report(
        vec![CoverageFormat::Jacoco],
        files,
        Vec::new(),
    ))
}

fn apply_jacoco_counter(entry: &mut JacocoFileAccum, ctype: &str, covered: usize, missed: usize) {
    match ctype {
        "LINE" => {
            entry.has_line_counter = true;
            entry.lines_covered += covered;
            entry.lines_valid += covered + missed;
        }
        "BRANCH" => {
            entry.has_branch_counter = true;
            entry.branches_covered += covered;
            entry.branches_valid += covered + missed;
        }
        "METHOD" => {
            entry.functions_covered += covered;
            entry.functions_valid += covered + missed;
        }
        _ => {}
    }
}

/// Deterministically merge multiple `CoverageReport`s (even across LCOV, Cobertura, and JaCoCo).
pub fn merge_coverage_reports(reports: &[CoverageReport]) -> CoverageReport {
    let mut formats_set: BTreeSet<CoverageFormat> = BTreeSet::new();
    let mut merged: BTreeMap<String, FileCoverage> = BTreeMap::new();
    let mut ignored_set: BTreeSet<String> = BTreeSet::new();

    for rep in reports {
        for &fmt in &rep.formats {
            formats_set.insert(fmt);
        }
        for ig in &rep.ignored_files {
            ignored_set.insert(ig.clone());
        }
        for f in &rep.files {
            merged
                .entry(f.path.clone())
                .and_modify(|existing| {
                    existing.lines_covered += f.lines_covered;
                    existing.lines_valid += f.lines_valid;
                    existing.line_rate_pct_x100 =
                        rate_pct_x100(existing.lines_covered, existing.lines_valid);
                    existing.branches_covered += f.branches_covered;
                    existing.branches_valid += f.branches_valid;
                    existing.branch_rate_pct_x100 =
                        rate_pct_x100(existing.branches_covered, existing.branches_valid);
                    existing.functions_covered += f.functions_covered;
                    existing.functions_valid += f.functions_valid;
                    existing.function_rate_pct_x100 =
                        rate_pct_x100(existing.functions_covered, existing.functions_valid);
                    let mut uncov: BTreeSet<u32> =
                        existing.uncovered_lines.iter().copied().collect();
                    uncov.extend(f.uncovered_lines.iter().copied());
                    existing.uncovered_lines = uncov.into_iter().collect();
                })
                .or_insert_with(|| f.clone());
        }
    }

    build_coverage_report(
        formats_set.into_iter().collect(),
        merged.into_values().collect(),
        ignored_set.into_iter().collect(),
    )
}

/// Evaluate a `CoverageReport` against ignore globs, aggregate thresholds (line/branch/function),
/// global per-file floor (`min_file_coverage_pct_x100`), and per-glob thresholds (`per_file_thresholds`).
pub fn evaluate_coverage_gate(
    report: &CoverageReport,
    opts: &CoverageGateOptions,
) -> CoverageGateReport {
    let mut kept = Vec::new();
    let mut ignored: BTreeSet<String> = report.ignored_files.iter().cloned().collect();

    for f in &report.files {
        let is_ignored = opts
            .ignore_globs
            .iter()
            .any(|pat| glob_matches(pat, &f.path));
        if is_ignored {
            ignored.insert(f.path.clone());
        } else {
            kept.push(f.clone());
        }
    }

    let filtered =
        build_coverage_report(report.formats.clone(), kept, ignored.into_iter().collect());

    let mut violations = Vec::new();

    if let Some(min_line) = opts.min_line_coverage_pct_x100 {
        if filtered.line_rate_pct_x100 < min_line {
            violations.push(CoverageViolation {
                code: "min_line_coverage_not_met".to_string(),
                file: None,
                actual_pct_x100: filtered.line_rate_pct_x100,
                required_pct_x100: min_line,
                message: format!(
                    "aggregate line coverage {} ({}/{}) is below required minimum {}",
                    format_pct_x100(filtered.line_rate_pct_x100),
                    filtered.lines_covered,
                    filtered.lines_valid,
                    format_pct_x100(min_line)
                ),
            });
        }
    }

    if let Some(min_branch) = opts.min_branch_coverage_pct_x100 {
        if filtered.branches_valid > 0 && filtered.branch_rate_pct_x100 < min_branch {
            violations.push(CoverageViolation {
                code: "min_branch_coverage_not_met".to_string(),
                file: None,
                actual_pct_x100: filtered.branch_rate_pct_x100,
                required_pct_x100: min_branch,
                message: format!(
                    "aggregate branch coverage {} ({}/{}) is below required minimum {}",
                    format_pct_x100(filtered.branch_rate_pct_x100),
                    filtered.branches_covered,
                    filtered.branches_valid,
                    format_pct_x100(min_branch)
                ),
            });
        }
    }

    if let Some(min_fn) = opts.min_function_coverage_pct_x100 {
        if filtered.functions_valid > 0 && filtered.function_rate_pct_x100 < min_fn {
            violations.push(CoverageViolation {
                code: "min_function_coverage_not_met".to_string(),
                file: None,
                actual_pct_x100: filtered.function_rate_pct_x100,
                required_pct_x100: min_fn,
                message: format!(
                    "aggregate function coverage {} ({}/{}) is below required minimum {}",
                    format_pct_x100(filtered.function_rate_pct_x100),
                    filtered.functions_covered,
                    filtered.functions_valid,
                    format_pct_x100(min_fn)
                ),
            });
        }
    }

    for f in &filtered.files {
        // Global per-file minimum floor
        if let Some(min_file) = opts.min_file_coverage_pct_x100 {
            if f.lines_valid > 0 && f.line_rate_pct_x100 < min_file {
                violations.push(CoverageViolation {
                    code: "file_min_coverage_not_met".to_string(),
                    file: Some(f.path.clone()),
                    actual_pct_x100: f.line_rate_pct_x100,
                    required_pct_x100: min_file,
                    message: format!(
                        "file '{}' line coverage {} ({}/{}) is below per-file minimum {}",
                        f.path,
                        format_pct_x100(f.line_rate_pct_x100),
                        f.lines_covered,
                        f.lines_valid,
                        format_pct_x100(min_file)
                    ),
                });
            }
        }

        // Targeted glob thresholds (e.g. `src/payments/*` -> 95%)
        for (pattern, &required) in &opts.per_file_thresholds {
            if glob_matches(pattern, &f.path)
                && f.lines_valid > 0
                && f.line_rate_pct_x100 < required
            {
                violations.push(CoverageViolation {
                    code: "file_pattern_coverage_not_met".to_string(),
                    file: Some(f.path.clone()),
                    actual_pct_x100: f.line_rate_pct_x100,
                    required_pct_x100: required,
                    message: format!(
                        "file '{}' (matched rule '{}') line coverage {} ({}/{}) is below required {}",
                        f.path,
                        pattern,
                        format_pct_x100(f.line_rate_pct_x100),
                        f.lines_covered,
                        f.lines_valid,
                        format_pct_x100(required)
                    ),
                });
            }
        }
    }

    CoverageGateReport {
        passed: violations.is_empty(),
        report: filtered,
        violations,
    }
}

/// Render a clean, deterministic Markdown PR summary table for GitHub/GitLab pull requests.
pub fn format_coverage_markdown(gate: &CoverageGateReport) -> String {
    let status = if gate.passed { "PASSED" } else { "FAILED" };
    let r = &gate.report;
    let mut md = String::new();
    md.push_str(&format!("## Code Coverage Gate: {status}\n\n"));
    md.push_str("| Metric | Covered | Total | Coverage |\n");
    md.push_str("|---|---:|---:|---:|\n");
    md.push_str(&format!(
        "| Lines | {} | {} | **{}** |\n",
        r.lines_covered,
        r.lines_valid,
        format_pct_x100(r.line_rate_pct_x100)
    ));
    if r.branches_valid > 0 {
        md.push_str(&format!(
            "| Branches | {} | {} | **{}** |\n",
            r.branches_covered,
            r.branches_valid,
            format_pct_x100(r.branch_rate_pct_x100)
        ));
    }
    if r.functions_valid > 0 {
        md.push_str(&format!(
            "| Functions | {} | {} | **{}** |\n",
            r.functions_covered,
            r.functions_valid,
            format_pct_x100(r.function_rate_pct_x100)
        ));
    }

    if !r.files.is_empty() {
        md.push_str("\n### File Breakdown\n\n");
        md.push_str("| File | Lines | Branches | Functions |\n");
        md.push_str("|---|---:|---:|---:|\n");
        for f in &r.files {
            let br_col = if f.branches_valid > 0 {
                format!(
                    "{} ({}/{})",
                    format_pct_x100(f.branch_rate_pct_x100),
                    f.branches_covered,
                    f.branches_valid
                )
            } else {
                "-".to_string()
            };
            let fn_col = if f.functions_valid > 0 {
                format!(
                    "{} ({}/{})",
                    format_pct_x100(f.function_rate_pct_x100),
                    f.functions_covered,
                    f.functions_valid
                )
            } else {
                "-".to_string()
            };
            md.push_str(&format!(
                "| `{}` | {} ({}/{}) | {} | {} |\n",
                f.path.replace('|', "\\|"),
                format_pct_x100(f.line_rate_pct_x100),
                f.lines_covered,
                f.lines_valid,
                br_col,
                fn_col
            ));
        }
    }

    if !r.ignored_files.is_empty() {
        md.push_str(&format!(
            "\n_Ignored {} file(s) via `--ignore` filters._\n",
            r.ignored_files.len()
        ));
    }

    if !gate.violations.is_empty() {
        md.push_str("\n### Threshold Violations\n\n");
        for v in &gate.violations {
            md.push_str(&format!("- `{}`: {}\n", v.code, v.message));
        }
    }

    md
}

/// Convert coverage gate violations into structured `CiAnnotation`s.
pub fn coverage_gate_to_annotations(gate: &CoverageGateReport) -> Vec<CiAnnotation> {
    gate.violations
        .iter()
        .map(|v| CiAnnotation {
            severity: AnnotationSeverity::Error,
            title: Some(format!("coverage: {}", v.code)),
            message: v.message.clone(),
            file: v.file.clone(),
            line: None,
            col: None,
            code: Some(v.code.clone()),
        })
        .collect()
}

/// Format coverage gate violations as secret-redacted native CI annotations.
pub fn format_coverage_annotations(
    gate: &CoverageGateReport,
    provider: CiProvider,
    redactor: Option<&SecretRedactor>,
) -> String {
    let anns = coverage_gate_to_annotations(gate);
    format_ci_annotations(&anns, provider, redactor)
}

/// Format coverage gate violations as GitLab CI Code Quality JSON.
pub fn format_coverage_gitlab_code_quality(
    gate: &CoverageGateReport,
    redactor: Option<&SecretRedactor>,
) -> serde_json::Value {
    let anns = coverage_gate_to_annotations(gate);
    format_gitlab_code_quality_json(&anns, redactor)
}

/// Deterministic, non-backtracking pure-Rust glob matcher supporting `*` (single segment),
/// `**` (cross-segment), and `?` (single char).
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let norm_pat = normalize_rel_path(pattern);
    let norm_txt = normalize_rel_path(text);
    let p_bytes = norm_pat.as_bytes();
    let t_bytes = norm_txt.as_bytes();
    let pn = p_bytes.len();
    let tn = t_bytes.len();

    // Guard against adversarial oversized inputs
    if pn > 512 || tn > 4096 {
        return false;
    }

    // DP table: dp[j] = whether p[..i] matches t[..j]
    let mut dp = vec![false; tn + 1];
    dp[0] = true;

    let mut i = 0usize;
    while i < pn {
        let mut next = vec![false; tn + 1];
        let b = p_bytes.get(i).copied().unwrap_or(0);
        if b == b'*' && p_bytes.get(i + 1).copied() == Some(b'*') {
            // Consume consecutive '*'
            while i < pn && p_bytes.get(i).copied() == Some(b'*') {
                i += 1;
            }
            // Optional trailing '/' after '**' allows matching zero directories (e.g. `**/Foo.swift` matching `Foo.swift`)
            let skip_slash = p_bytes.get(i).copied() == Some(b'/');
            if skip_slash {
                i += 1;
            }
            // `**/` matches either 0 chars (if at start or after '/') OR any prefix ending at '/'
            if skip_slash {
                let mut seen_true = false;
                for j in 0..=tn {
                    if dp.get(j).copied().unwrap_or(false) {
                        seen_true = true;
                        if let Some(slot) = next.get_mut(j) {
                            *slot = true;
                        }
                    } else if seen_true && j > 0 && t_bytes.get(j - 1).copied() == Some(b'/') {
                        if let Some(slot) = next.get_mut(j) {
                            *slot = true;
                        }
                    }
                }
            } else {
                // `**` matches any sequence of characters including '/'
                let mut seen_true = false;
                for j in 0..=tn {
                    if dp.get(j).copied().unwrap_or(false) {
                        seen_true = true;
                    }
                    if seen_true {
                        if let Some(slot) = next.get_mut(j) {
                            *slot = true;
                        }
                    }
                }
            }
        } else if b == b'*' {
            i += 1;
            // `*` matches 0 or more non-'/' characters
            let mut active = false;
            for j in 0..=tn {
                if dp.get(j).copied().unwrap_or(false) {
                    active = true;
                }
                if active {
                    if let Some(slot) = next.get_mut(j) {
                        *slot = true;
                    }
                }
                if j < tn && t_bytes.get(j).copied() == Some(b'/') {
                    active = false;
                }
            }
        } else if b == b'?' {
            i += 1;
            for j in 0..tn {
                if dp.get(j).copied().unwrap_or(false) && t_bytes.get(j).copied() != Some(b'/') {
                    if let Some(slot) = next.get_mut(j + 1) {
                        *slot = true;
                    }
                }
            }
        } else {
            i += 1;
            for j in 0..tn {
                if dp.get(j).copied().unwrap_or(false) && t_bytes.get(j).copied() == Some(b) {
                    if let Some(slot) = next.get_mut(j + 1) {
                        *slot = true;
                    }
                }
            }
        }
        dp = next;
    }

    dp.get(tn).copied().unwrap_or(false)
}

fn build_coverage_report(
    formats: Vec<CoverageFormat>,
    mut files: Vec<FileCoverage>,
    ignored_files: Vec<String>,
) -> CoverageReport {
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut lines_covered = 0usize;
    let mut lines_valid = 0usize;
    let mut branches_covered = 0usize;
    let mut branches_valid = 0usize;
    let mut functions_covered = 0usize;
    let mut functions_valid = 0usize;

    for f in &files {
        lines_covered += f.lines_covered;
        lines_valid += f.lines_valid;
        branches_covered += f.branches_covered;
        branches_valid += f.branches_valid;
        functions_covered += f.functions_covered;
        functions_valid += f.functions_valid;
    }

    CoverageReport {
        formats,
        files,
        ignored_files,
        lines_covered,
        lines_valid,
        line_rate_pct_x100: rate_pct_x100(lines_covered, lines_valid),
        branches_covered,
        branches_valid,
        branch_rate_pct_x100: rate_pct_x100(branches_covered, branches_valid),
        functions_covered,
        functions_valid,
        function_rate_pct_x100: rate_pct_x100(functions_covered, functions_valid),
    }
}

fn normalize_rel_path(raw: &str) -> String {
    let s = raw.trim().replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

fn extract_xml_attr(tag: &str, name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{name}={quote}");
        let mut search_from = 0usize;
        while let Some(rel) = tag.get(search_from..).and_then(|s| s.find(&needle)) {
            let idx = search_from + rel;
            let boundary_ok = idx == 0
                || tag
                    .as_bytes()
                    .get(idx - 1)
                    .map(|&b| b.is_ascii_whitespace())
                    .unwrap_or(false);
            if boundary_ok {
                let val_start = idx + needle.len();
                let tail = tag.get(val_start..)?;
                let end = tail.find(quote)?;
                return Some(tail.get(..end)?.to_string());
            }
            search_from = idx + needle.len();
        }
    }
    None
}

fn parse_condition_coverage(raw: &str) -> Option<(usize, usize)> {
    let lp = raw.find('(')?;
    let inside = raw.get(lp + 1..)?;
    let rp = inside.find(')')?;
    let pair = inside.get(..rp)?;
    let (cov_s, valid_s) = pair.split_once('/')?;
    let cov = cov_s.trim().parse::<usize>().ok()?;
    let valid = valid_s.trim().parse::<usize>().ok()?;
    Some((cov, valid))
}

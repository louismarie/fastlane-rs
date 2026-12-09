use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuildTool {
    Xcodebuild,
    Gradle,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildDiagnostic {
    pub severity: DiagnosticSeverity,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TestStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestCaseResult {
    pub suite: String,
    pub name: String,
    pub status: TestStatus,
    pub duration_secs: Option<String>,
    pub failure_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestSuiteSummary {
    pub name: String,
    pub tests: usize,
    pub failures: usize,
    pub skipped: usize,
    pub duration_secs: Option<String>,
    pub cases: Vec<TestCaseResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildLogReport {
    pub tool: BuildTool,
    pub succeeded: Option<bool>,
    pub errors: Vec<BuildDiagnostic>,
    pub warnings: Vec<BuildDiagnostic>,
    pub tasks: Vec<String>,
    pub test_suites: Vec<TestSuiteSummary>,
    pub total_tests: usize,
    pub total_failures: usize,
    pub total_skipped: usize,
}

pub fn parse_build_log(tool: BuildTool, log: &str) -> BuildLogReport {
    match tool {
        BuildTool::Xcodebuild => parse_xcodebuild_log(log),
        BuildTool::Gradle => parse_gradle_log(log),
    }
}

/// Parse `xcodebuild` build & XCTest logs (`xcbeautify`-style) into structured warnings,
/// errors, and per-suite test summaries.
pub fn parse_xcodebuild_log(log: &str) -> BuildLogReport {
    let mut succeeded = None;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut tasks = Vec::new();
    let mut suites_by_name: BTreeMap<String, Vec<TestCaseResult>> = BTreeMap::new();
    let mut pending_failures: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut suite_durations: BTreeMap<String, String> = BTreeMap::new();
    let mut current_suite = String::from("XCTest");

    for raw_line in log.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if line.contains("** BUILD SUCCEEDED **") || line.contains("** TEST SUCCEEDED **") {
            succeeded = Some(true);
            continue;
        }
        if line.contains("** BUILD FAILED **") || line.contains("** TEST FAILED **") {
            succeeded = Some(false);
            continue;
        }

        // Track build actions like CompileSwift / Ld / Signing
        if let Some(rest) = line.strip_prefix("CompileSwift ") {
            tasks.push(format!("CompileSwift {rest}"));
            continue;
        }
        if let Some(rest) = line.strip_prefix("Ld ") {
            tasks.push(format!("Ld {rest}"));
            continue;
        }

        // Test Suite 'MyTests' started at ...
        if let Some(rest) = line.strip_prefix("Test Suite '") {
            if let Some(end_q) = rest.find('\'') {
                let sname = rest.get(..end_q).unwrap_or("XCTest");
                if !sname.ends_with(".xctest") && sname != "All tests" && sname != "Selected tests"
                {
                    current_suite = sname.to_string();
                }
            }
            continue;
        }

        // Executed 5 tests, with 1 failure (0 unexpected) in 0.145 (0.150) seconds
        if line.starts_with("Executed ") && line.contains(" seconds") {
            if let Some(in_idx) = line.find(" in ") {
                let after_in = line.get(in_idx + 4..).unwrap_or("");
                if let Some(dur) = after_in.split_whitespace().next() {
                    suite_durations
                        .entry(current_suite.clone())
                        .or_insert_with(|| dur.to_string());
                }
            }
            continue;
        }

        // XCTest failure detail: /path/File.swift:42: error: -[Suite testMethod] : XCTAssertEqual failed...
        if let Some((suite, test_name, msg)) = parse_xctest_failure_detail(line) {
            pending_failures.insert((suite, test_name), msg.clone());
            if let Some(diag) = parse_clang_swift_diagnostic(line, DiagnosticSeverity::Error) {
                errors.push(diag);
            }
            continue;
        }

        // Test Case '-[Suite testMethod]' passed (0.012 seconds).
        // Test Case 'Suite.testMethod' failed (0.123 seconds).
        // Test case 'Suite.testMethod()' passed on 'iPhone 15' (0.042 seconds)
        if line.starts_with("Test Case '") || line.starts_with("Test case '") {
            if let Some(mut tc) = parse_xcode_test_case_line(line, &current_suite) {
                if tc.status == TestStatus::Failed {
                    if let Some(msg) = pending_failures.remove(&(tc.suite.clone(), tc.name.clone()))
                    {
                        tc.failure_message = Some(msg);
                    }
                }
                suites_by_name.entry(tc.suite.clone()).or_default().push(tc);
            }
            continue;
        }

        // Compiler / linker diagnostics
        if let Some(diag) = parse_clang_swift_diagnostic(line, DiagnosticSeverity::Error) {
            errors.push(diag);
        } else if let Some(diag) = parse_clang_swift_diagnostic(line, DiagnosticSeverity::Warning) {
            warnings.push(diag);
        } else if line.starts_with("clang: error:")
            || line.starts_with("ld: error:")
            || line.starts_with("error:")
            || line.starts_with("xcodebuild: error:")
        {
            errors.push(BuildDiagnostic {
                severity: DiagnosticSeverity::Error,
                file: None,
                line: None,
                column: None,
                message: line.to_string(),
            });
        } else if line.starts_with("warning:") || line.starts_with("ld: warning:") {
            warnings.push(BuildDiagnostic {
                severity: DiagnosticSeverity::Warning,
                file: None,
                line: None,
                column: None,
                message: line.to_string(),
            });
        }
    }

    finalize_report(
        BuildTool::Xcodebuild,
        succeeded,
        errors,
        warnings,
        tasks,
        suites_by_name,
        suite_durations,
    )
}

/// Parse `gradle` build & unit test logs into structured warnings, errors, tasks, and JUnit summaries.
pub fn parse_gradle_log(log: &str) -> BuildLogReport {
    let mut succeeded = None;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut tasks = Vec::new();
    let mut suites_by_name: BTreeMap<String, Vec<TestCaseResult>> = BTreeMap::new();
    let suite_durations: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in log.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("BUILD SUCCESSFUL") {
            succeeded = Some(true);
            continue;
        }
        if line.starts_with("BUILD FAILED") {
            succeeded = Some(false);
            continue;
        }

        if let Some(task_line) = line.strip_prefix("> Task ") {
            tasks.push(task_line.to_string());
            if task_line.ends_with(" FAILED") {
                errors.push(BuildDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    file: None,
                    line: None,
                    column: None,
                    message: format!("Gradle task failed: {task_line}"),
                });
            }
            continue;
        }

        // Kotlin compiler: `e: file:///path/Main.kt:12:5 Unresolved reference: foo`
        // or `e: /path/Main.kt: (12, 5): Unresolved reference: foo`
        if let Some(rest) = line.strip_prefix("e: ") {
            errors.push(parse_kotlin_diagnostic(rest, DiagnosticSeverity::Error));
            continue;
        }
        if let Some(rest) = line.strip_prefix("w: ") {
            warnings.push(parse_kotlin_diagnostic(rest, DiagnosticSeverity::Warning));
            continue;
        }

        // Java compiler: `/path/App.java:20: error: cannot find symbol`
        if let Some(diag) = parse_clang_swift_diagnostic(line, DiagnosticSeverity::Error) {
            errors.push(diag);
            continue;
        }
        if let Some(diag) = parse_clang_swift_diagnostic(line, DiagnosticSeverity::Warning) {
            warnings.push(diag);
            continue;
        }

        // Gradle test lines: `com.example.AppTest > testLogin PASSED` / `FAILED` / `SKIPPED`
        if let Some(tc) = parse_gradle_test_case_line(line) {
            suites_by_name.entry(tc.suite.clone()).or_default().push(tc);
        }
    }

    finalize_report(
        BuildTool::Gradle,
        succeeded,
        errors,
        warnings,
        tasks,
        suites_by_name,
        suite_durations,
    )
}

fn finalize_report(
    tool: BuildTool,
    succeeded: Option<bool>,
    errors: Vec<BuildDiagnostic>,
    warnings: Vec<BuildDiagnostic>,
    tasks: Vec<String>,
    suites_by_name: BTreeMap<String, Vec<TestCaseResult>>,
    suite_durations: BTreeMap<String, String>,
) -> BuildLogReport {
    let mut test_suites = Vec::new();
    let mut total_tests = 0usize;
    let mut total_failures = 0usize;
    let mut total_skipped = 0usize;

    for (name, cases) in suites_by_name {
        let tests = cases.len();
        let failures = cases
            .iter()
            .filter(|c| c.status == TestStatus::Failed)
            .count();
        let skipped = cases
            .iter()
            .filter(|c| c.status == TestStatus::Skipped)
            .count();
        total_tests += tests;
        total_failures += failures;
        total_skipped += skipped;
        let duration_secs = suite_durations.get(&name).cloned();
        test_suites.push(TestSuiteSummary {
            name,
            tests,
            failures,
            skipped,
            duration_secs,
            cases,
        });
    }

    BuildLogReport {
        tool,
        succeeded,
        errors,
        warnings,
        tasks,
        test_suites,
        total_tests,
        total_failures,
        total_skipped,
    }
}

fn parse_clang_swift_diagnostic(
    line: &str,
    severity: DiagnosticSeverity,
) -> Option<BuildDiagnostic> {
    let marker = match severity {
        DiagnosticSeverity::Error => ": error: ",
        DiagnosticSeverity::Warning => ": warning: ",
    };
    let idx = line.find(marker)?;
    let prefix = line.get(..idx)?;
    let message = line.get(idx + marker.len()..)?.trim().to_string();

    // prefix can be `file:line:col` or `file:line`
    let mut parts = prefix.rsplitn(3, ':');
    let p0 = parts.next()?;
    let p1 = parts.next();
    let p2 = parts.next();

    let (file, line_no, col_no) = match (p2, p1, p0.parse::<usize>().ok()) {
        (Some(f), Some(l_str), Some(col)) => {
            if let Ok(l) = l_str.parse::<usize>() {
                (f.to_string(), Some(l), Some(col))
            } else {
                (prefix.to_string(), None, None)
            }
        }
        (None, Some(f), Some(l)) => (f.to_string(), Some(l), None),
        _ => (prefix.to_string(), None, None),
    };

    Some(BuildDiagnostic {
        severity,
        file: Some(file),
        line: line_no,
        column: col_no,
        message,
    })
}

fn parse_kotlin_diagnostic(rest: &str, severity: DiagnosticSeverity) -> BuildDiagnostic {
    let cleaned = rest.strip_prefix("file://").unwrap_or(rest);
    // Pattern 1: `/path/Main.kt:12:5 Message`
    if let Some((loc, msg)) = cleaned.split_once(' ') {
        let loc_trimmed = loc.trim_end_matches(':');
        let mut r = loc_trimmed.rsplitn(3, ':');
        if let (Some(c_str), Some(l_str), Some(file)) = (r.next(), r.next(), r.next()) {
            if let (Ok(l), Ok(c)) = (l_str.parse::<usize>(), c_str.parse::<usize>()) {
                return BuildDiagnostic {
                    severity,
                    file: Some(file.to_string()),
                    line: Some(l),
                    column: Some(c),
                    message: msg.trim().to_string(),
                };
            }
        }
    }
    // Pattern 2: `/path/Main.kt: (12, 5): Message`
    if let Some((file, after)) = cleaned.split_once(": (") {
        if let Some((coords, msg)) = after.split_once("): ") {
            if let Some((l_str, c_str)) = coords.split_once(',') {
                if let (Ok(l), Ok(c)) =
                    (l_str.trim().parse::<usize>(), c_str.trim().parse::<usize>())
                {
                    return BuildDiagnostic {
                        severity,
                        file: Some(file.to_string()),
                        line: Some(l),
                        column: Some(c),
                        message: msg.trim().to_string(),
                    };
                }
            }
        }
    }

    BuildDiagnostic {
        severity,
        file: None,
        line: None,
        column: None,
        message: rest.trim().to_string(),
    }
}

fn parse_xctest_failure_detail(line: &str) -> Option<(String, String, String)> {
    let err_idx = line.find(": error: ")?;
    let after_err = line.get(err_idx + ": error: ".len()..)?;
    let (test_ref, msg) = after_err.split_once(" : ")?;
    let (suite, name) = parse_xcode_test_identifier(test_ref.trim(), "XCTest");
    Some((suite, name, msg.trim().to_string()))
}

fn parse_xcode_test_case_line(line: &str, default_suite: &str) -> Option<TestCaseResult> {
    let first_q = line.find('\'')?;
    let after_q = line.get(first_q + 1..)?;
    let end_q = after_q.find('\'')?;
    let raw_id = after_q.get(..end_q)?;
    let tail = after_q.get(end_q + 1..)?.trim();

    let status = if tail.starts_with("passed") {
        TestStatus::Passed
    } else if tail.starts_with("failed") {
        TestStatus::Failed
    } else if tail.starts_with("skipped") {
        TestStatus::Skipped
    } else {
        return None;
    };

    let duration_secs = tail.find('(').and_then(|lp| {
        let inside = tail.get(lp + 1..)?;
        let rp = inside.find(')')?;
        let chunk = inside.get(..rp)?;
        chunk.split_whitespace().next().map(String::from)
    });

    let (suite, name) = parse_xcode_test_identifier(raw_id, default_suite);
    Some(TestCaseResult {
        suite,
        name,
        status,
        duration_secs,
        failure_message: None,
    })
}

fn parse_xcode_test_identifier(raw: &str, default_suite: &str) -> (String, String) {
    // Objective-C / XCTest format: `-[MyTests testExample]`
    if let Some(inner) = raw.strip_prefix("-[").and_then(|s| s.strip_suffix(']')) {
        if let Some((suite, method)) = inner.split_once(' ') {
            return (suite.to_string(), method.to_string());
        }
    }
    // Swift format: `MyTests.testExample()` or `MyTests.testExample`
    if let Some((suite, method)) = raw.split_once('.') {
        return (suite.to_string(), method.trim_end_matches("()").to_string());
    }
    (default_suite.to_string(), raw.to_string())
}

fn parse_gradle_test_case_line(line: &str) -> Option<TestCaseResult> {
    let (suite_part, rest) = line.split_once(" > ")?;
    let suite = suite_part.trim();
    if suite.is_empty() || suite.contains(' ') {
        return None;
    }
    let (name_part, status) = if let Some(n) = rest.strip_suffix(" PASSED") {
        (n, TestStatus::Passed)
    } else if let Some(n) = rest.strip_suffix(" FAILED") {
        (n, TestStatus::Failed)
    } else {
        let n = rest.strip_suffix(" SKIPPED")?;
        (n, TestStatus::Skipped)
    };

    let name = name_part.trim().trim_end_matches("()").to_string();
    let failure_message = if status == TestStatus::Failed {
        Some(format!("Test {suite}.{name} failed"))
    } else {
        None
    };

    Some(TestCaseResult {
        suite: suite.to_string(),
        name,
        status,
        duration_secs: None,
        failure_message,
    })
}

impl BuildLogReport {
    /// Render a deterministic JUnit XML report suitable for CI systems (GitHub Actions, GitLab, Jenkins, CircleCI).
    pub fn to_junit_xml(&self) -> String {
        let mut out = String::new();
        out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        out.push_str(&format!(
            "<testsuites tests=\"{}\" failures=\"{}\" skipped=\"{}\">\n",
            self.total_tests, self.total_failures, self.total_skipped
        ));
        for suite in &self.test_suites {
            let time_attr = suite
                .duration_secs
                .as_deref()
                .map(|t| format!(" time=\"{}\"", xml_escape_attr(t)))
                .unwrap_or_default();
            out.push_str(&format!(
                "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" skipped=\"{}\"{time_attr}>\n",
                xml_escape_attr(&suite.name),
                suite.tests,
                suite.failures,
                suite.skipped
            ));
            for tc in &suite.cases {
                let tc_time = tc
                    .duration_secs
                    .as_deref()
                    .map(|t| format!(" time=\"{}\"", xml_escape_attr(t)))
                    .unwrap_or_default();
                let cls = xml_escape_attr(&tc.suite);
                let name = xml_escape_attr(&tc.name);
                match tc.status {
                    TestStatus::Passed => {
                        out.push_str(&format!(
                            "    <testcase classname=\"{cls}\" name=\"{name}\"{tc_time}/>\n"
                        ));
                    }
                    TestStatus::Skipped => {
                        out.push_str(&format!(
                            "    <testcase classname=\"{cls}\" name=\"{name}\"{tc_time}>\n      <skipped/>\n    </testcase>\n"
                        ));
                    }
                    TestStatus::Failed => {
                        let msg = tc.failure_message.as_deref().unwrap_or("Test failed");
                        out.push_str(&format!(
                            "    <testcase classname=\"{cls}\" name=\"{name}\"{tc_time}>\n      <failure message=\"{}\">{}</failure>\n    </testcase>\n",
                            xml_escape_attr(msg),
                            xml_escape_text(msg)
                        ));
                    }
                }
            }
            out.push_str("  </testsuite>\n");
        }
        out.push_str("</testsuites>\n");
        out
    }

    /// Format a compact `xcbeautify`-style human-readable summary.
    pub fn format_pretty(&self) -> String {
        let mut lines = Vec::new();
        for w in &self.warnings {
            let loc = format_diag_loc(w);
            lines.push(format!("[!] {loc}{}", w.message));
        }
        for e in &self.errors {
            let loc = format_diag_loc(e);
            lines.push(format!("[x] {loc}{}", e.message));
        }
        for s in &self.test_suites {
            lines.push(format!(
                "Suite {}: {} tests, {} failed, {} skipped",
                s.name, s.tests, s.failures, s.skipped
            ));
        }
        let verdict = match self.succeeded {
            Some(true) => "SUCCEEDED",
            Some(false) => "FAILED",
            None => "UNKNOWN",
        };
        lines.push(format!(
            "Result: {verdict} ({} errors, {} warnings, {}/{} tests passed)",
            self.errors.len(),
            self.warnings.len(),
            self.total_tests
                .saturating_sub(self.total_failures + self.total_skipped),
            self.total_tests
        ));
        lines.join("\n")
    }
}

fn format_diag_loc(d: &BuildDiagnostic) -> String {
    match (&d.file, d.line, d.column) {
        (Some(f), Some(l), Some(c)) => format!("{f}:{l}:{c}: "),
        (Some(f), Some(l), None) => format!("{f}:{l}: "),
        (Some(f), None, None) => format!("{f}: "),
        _ => String::new(),
    }
}

fn xml_escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

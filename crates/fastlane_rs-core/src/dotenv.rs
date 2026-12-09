use crate::error::FastlaneError;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Parse a `.env` / `.env.<flavor>` file into a deterministic `BTreeMap`.
///
/// Supports Fastlane/dotenv conventions:
/// - `#` full-line comments and blank lines
/// - Optional leading `export ` keyword
/// - Single-quoted literals (`'...'`, no escape or variable expansion)
/// - Double-quoted strings (`"..."`, with `\n`, `\r`, `\t`, `\"`, `\\` and `$VAR`/`${VAR}` expansion)
/// - Unquoted values (strips inline `#` comments preceded by whitespace, expands `$VAR`/`${VAR}`)
pub fn parse_dotenv(content: &str) -> Result<BTreeMap<String, String>, FastlaneError> {
    parse_dotenv_with_context(content, &BTreeMap::new())
}

pub fn parse_dotenv_with_context(
    content: &str,
    existing: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, FastlaneError> {
    let mut out = BTreeMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);

        let (raw_key, raw_val) =
            body.split_once('=')
                .ok_or_else(|| FastlaneError::DotenvError {
                    message: format!("invalid dotenv line {line_no}: expected KEY=VALUE"),
                })?;

        let key = raw_key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return Err(FastlaneError::DotenvError {
                message: format!("invalid dotenv key '{key}' on line {line_no}"),
            });
        }

        let val_trimmed = raw_val.trim();
        let parsed = if val_trimmed.starts_with('\'') {
            parse_single_quoted(val_trimmed, line_no)?
        } else if val_trimmed.starts_with('"') {
            let unescaped = parse_double_quoted(val_trimmed, line_no)?;
            expand_vars(&unescaped, &out, existing)
        } else {
            let stripped = strip_inline_comment(val_trimmed).trim();
            expand_vars(stripped, &out, existing)
        };

        out.insert(key.to_string(), parsed);
    }
    Ok(out)
}

fn parse_single_quoted(raw: &str, line_no: usize) -> Result<String, FastlaneError> {
    let inner = raw.strip_prefix('\'').unwrap_or("");
    let end = inner.find('\'').ok_or_else(|| FastlaneError::DotenvError {
        message: format!("unterminated single-quoted value on line {line_no}"),
    })?;
    Ok(inner.get(..end).unwrap_or("").to_string())
}

fn parse_double_quoted(raw: &str, line_no: usize) -> Result<String, FastlaneError> {
    let inner = raw.strip_prefix('"').unwrap_or("");
    let mut out = String::new();
    let mut chars = inner.chars();
    let mut closed = false;
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('$') => {
                    out.push('\\');
                    out.push('$');
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => {
                    return Err(FastlaneError::DotenvError {
                        message: format!(
                            "dangling escape in double-quoted value on line {line_no}"
                        ),
                    });
                }
            }
        } else if c == '"' {
            closed = true;
            break;
        } else {
            out.push(c);
        }
    }
    if !closed {
        return Err(FastlaneError::DotenvError {
            message: format!("unterminated double-quoted value on line {line_no}"),
        });
    }
    Ok(out)
}

fn strip_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if bytes.get(i) == Some(&b'#') && i > 0 && matches!(bytes.get(i - 1), Some(b' ' | b'\t')) {
            return raw.get(..i).unwrap_or(raw);
        }
    }
    raw
}

fn expand_vars(
    input: &str,
    current: &BTreeMap<String, String>,
    existing: &BTreeMap<String, String>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars.get(i).copied().unwrap_or('\0');
        if ch == '\\' && chars.get(i + 1) == Some(&'$') {
            out.push('$');
            i += 2;
            continue;
        }
        if ch == '$' {
            if chars.get(i + 1) == Some(&'{') {
                let mut j = i + 2;
                let mut name = String::new();
                while let Some(&c) = chars.get(j) {
                    if c == '}' {
                        break;
                    }
                    name.push(c);
                    j += 1;
                }
                if chars.get(j) == Some(&'}') && !name.is_empty() {
                    if let Some(val) = current.get(&name).or_else(|| existing.get(&name)) {
                        out.push_str(val);
                    }
                    i = j + 1;
                    continue;
                }
            } else {
                let mut j = i + 1;
                let mut name = String::new();
                while let Some(&c) = chars.get(j) {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        name.push(c);
                        j += 1;
                    } else {
                        break;
                    }
                }
                if !name.is_empty() {
                    if let Some(val) = current.get(&name).or_else(|| existing.get(&name)) {
                        out.push_str(val);
                    }
                    i = j;
                    continue;
                }
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Apply Fastlane's exact dotenv precedence from an in-memory map of dotenv files:
///
/// 1. Pre-existing process environment (`base_env`) is preserved against `.env` and `.env.default` (`Dotenv.load`).
/// 2. `.env` fills missing keys first, then `.env.default` fills remaining missing keys.
/// 3. Each `--env <flavor>` (in order, e.g. `["staging", "ci"]`) calls `Dotenv.overload(".env.<flavor>")`,
///    which OVERWRITES keys from `.env`, `.env.default`, earlier flavors, and `base_env` — matching
///    upstream Fastlane's `DotenvHelper.load_dot_env`.
pub fn load_fastlane_dotenv_from_map(
    base_env: &BTreeMap<String, String>,
    files: &BTreeMap<String, String>,
    flavors: &[String],
) -> Result<BTreeMap<String, String>, FastlaneError> {
    let mut env = base_env.clone();

    // Step 1: Dotenv.load('.env', '.env.default') — non-overwriting, .env wins over .env.default
    for filename in [".env", ".env.default"] {
        if let Some(content) = files.get(filename) {
            let parsed = parse_dotenv_with_context(content, &env)?;
            for (k, v) in parsed {
                env.entry(k).or_insert(v);
            }
        }
    }

    // Step 2: Dotenv.overload(".env.<flavor>") for each flavor in order
    for flavor in flavors {
        let trimmed = flavor.trim();
        if trimmed.is_empty() {
            continue;
        }
        let filename = format!(".env.{trimmed}");
        if let Some(content) = files.get(&filename) {
            let parsed = parse_dotenv_with_context(content, &env)?;
            for (k, v) in parsed {
                env.insert(k, v);
            }
        }
    }

    Ok(env)
}

/// Load `.env`, `.env.default`, and `.env.<flavor>` files from disk across `search_dirs`
/// (typically `[fastlane_dir, project_root]`), applying Fastlane's exact precedence.
pub fn load_fastlane_dotenv(
    search_dirs: &[&Path],
    base_env: &BTreeMap<String, String>,
    flavors: &[String],
) -> Result<BTreeMap<String, String>, FastlaneError> {
    let mut files = BTreeMap::new();
    let mut names = vec![".env".to_string(), ".env.default".to_string()];
    for flavor in flavors {
        let trimmed = flavor.trim();
        if !trimmed.is_empty() {
            names.push(format!(".env.{trimmed}"));
        }
    }

    // First directory in `search_dirs` (e.g. `fastlane/`) wins if a filename exists in both.
    for name in names {
        for dir in search_dirs {
            let candidate = dir.join(&name);
            if candidate.is_file() {
                files.insert(name.clone(), fs::read_to_string(&candidate)?);
                break;
            }
        }
    }

    load_fastlane_dotenv_from_map(base_env, &files, flavors)
}

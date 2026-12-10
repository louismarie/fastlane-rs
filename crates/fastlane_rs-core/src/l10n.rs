//! Mobile Localization (i18n) Auditor & OASIS XLIFF 1.2 Exporter.
//!
//! Pure-Rust (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`):
//! - Parses iOS `.strings` (UTF-8 / UTF-16LE / UTF-16BE with comments & `\Uxxxx` escapes),
//!   iOS `.stringsdict` (XML & binary `bplist00` plural rules), Xcode 15+ `Localizable.xcstrings`
//!   String Catalog JSON (including `shouldTranslate`, `extractionState`, plural/device
//!   `variations`, and multi-variable `substitutions`), and Android `res/values*/strings.xml`
//!   (including `<string>`, `<plurals>`, `<string-array>`, `<xliff:g>`, `translatable="false"`,
//!   and `formatted="false"`).
//! - Detects missing keys across target locales, runtime-crashing printf/format specifier
//!   mismatches (`%@`, `%d`, `%lld`, `%1$s`, `%2$.2f` across positional & non-positional forms),
//!   duplicate keys, empty translations, missing plural `other` categories, mismatched Android
//!   `<string-array>` lengths, and App Store / Google Play metadata character limits
//!   (`30` / `80` / `100` / `170` / `500` / `4000` chars).
//! - Emits schema-valid **OASIS SARIF 2.1.0** diagnostics and deterministic **OASIS XLIFF 1.2**
//!   XML bundles for translators (with round-trip parser & structural validator).

use crate::audit::{build_sarif_2_1_0, SarifLevel, SarifLog, UnifiedAuditFinding};
use crate::bplist::parse_plist_bytes;
use crate::error::FastlaneError;
use crate::match_vault::PlistValue;
use crate::metadata::{
    load_android_metadata, load_ios_metadata, validate_android_metadata, validate_ios_metadata,
    AndroidMetadata, IosMetadata, MetadataSeverity, ANDROID_CHANGELOG_MAX_CHARS,
    ANDROID_FULL_DESCRIPTION_MAX_CHARS, ANDROID_SHORT_DESCRIPTION_MAX_CHARS,
    ANDROID_TITLE_MAX_CHARS, IOS_DESCRIPTION_MAX_CHARS, IOS_KEYWORDS_MAX_CHARS, IOS_NAME_MAX_CHARS,
    IOS_PROMOTIONAL_TEXT_MAX_CHARS, IOS_RELEASE_NOTES_MAX_CHARS, IOS_SUBTITLE_MAX_CHARS,
};
use crate::redact::SecretRedactor;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Official CLDR plural categories supported by iOS `.stringsdict`, `.xcstrings`, and Android `<plurals>`.
pub const VALID_PLURAL_CATEGORIES: &[&str] = &["zero", "one", "two", "few", "many", "other"];

/// Official Xcode 15+ String Catalog device variation keys.
pub const VALID_XCSTRINGS_DEVICES: &[&str] = &[
    "iphone",
    "ipad",
    "ipod",
    "mac",
    "applewatch",
    "appletv",
    "applevision",
    "other",
];

/// OASIS XLIFF 1.2 XML namespace URI.
pub const XLIFF_1_2_NAMESPACE: &str = "urn:oasis:names:tc:xliff:document:1.2";

/// Maximum XML nesting depth enforced by pure-Rust XML parsers.
pub const MAX_L10N_XML_DEPTH: usize = 64;

/// Maximum single localization file size accepted (16 MiB).
pub const MAX_L10N_FILE_BYTES: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Core Data Model
// ---------------------------------------------------------------------------

/// Platform dialect determining printf specifier compatibility rules.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum L10nPlatform {
    Ios,
    Android,
}

/// Source format of a parsed localization artifact.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum L10nFileFormat {
    IosStrings,
    IosStringsdict,
    IosXcstrings,
    AndroidStringsXml,
}

/// Kind of localized resource entry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum L10nEntryKind {
    String,
    PluralItem,
    PluralFormat,
    DeviceVariation,
    StringArrayItem,
}

/// Translation lifecycle state (from `.xcstrings` or inferred from `.strings`/`strings.xml`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum L10nTranslationState {
    Translated,
    NeedsReview,
    New,
    Stale,
}

impl L10nTranslationState {
    pub fn as_xliff_state(&self) -> &'static str {
        match self {
            Self::Translated => "translated",
            Self::NeedsReview => "needs-review-translation",
            Self::New => "new",
            Self::Stale => "needs-review-l10n",
        }
    }
}

/// Single localized entry inside a locale table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct L10nEntry {
    pub key: String,
    pub value: String,
    pub kind: L10nEntryKind,
    pub platform: L10nPlatform,
    pub source_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub translatable: bool,
    pub formatted: bool,
    pub state: L10nTranslationState,
}

/// Duplicate key occurrence observed within a single localization file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct L10nDuplicateKey {
    pub key: String,
    pub locale: String,
    pub source_file: String,
    pub first_line: Option<usize>,
    pub duplicate_line: Option<usize>,
}

/// Structural issue captured directly during parsing (e.g., missing plural `other` category).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct L10nParseDiagnostic {
    pub severity: L10nSeverity,
    pub code: String,
    pub locale: Option<String>,
    pub key: Option<String>,
    pub source_file: String,
    pub line: Option<usize>,
    pub message: String,
}

/// Parsed single-locale localization file (`.strings`, `.stringsdict`, or `strings.xml`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct L10nFile {
    pub platform: L10nPlatform,
    pub format: L10nFileFormat,
    pub locale: String,
    pub source_file: String,
    pub entries: BTreeMap<String, L10nEntry>,
    /// Recorded Android `<string-array>` item counts by array name.
    #[serde(default)]
    pub string_array_lengths: BTreeMap<String, usize>,
    /// Recorded plural category sets by plural key (e.g. `"items_count"` -> `{"one", "other"}`).
    #[serde(default)]
    pub plural_categories: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub duplicates: Vec<L10nDuplicateKey>,
    #[serde(default)]
    pub parse_diagnostics: Vec<L10nParseDiagnostic>,
}

/// Multi-locale localization catalog aggregated from one or more files / `.xcstrings`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct L10nCatalog {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_language: Option<String>,
    pub locales: BTreeMap<String, BTreeMap<String, L10nEntry>>,
    /// Per-locale `<string-array>` lengths for cross-locale comparison.
    #[serde(default)]
    pub string_array_lengths: BTreeMap<String, BTreeMap<String, usize>>,
    /// Per-locale plural categories by key.
    #[serde(default)]
    pub plural_categories: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// Non-translatable keys (e.g. `shouldTranslate: false` or `translatable="false"`).
    #[serde(default)]
    pub non_translatable_keys: BTreeSet<String>,
    /// Stale keys marked by Xcode String Catalog `extractionState == "stale"`.
    #[serde(default)]
    pub stale_keys: BTreeSet<String>,
    /// Translator comments by key (preserving comments for XLIFF `<note>`).
    #[serde(default)]
    pub comments: BTreeMap<String, String>,
    #[serde(default)]
    pub duplicates: Vec<L10nDuplicateKey>,
    #[serde(default)]
    pub parse_diagnostics: Vec<L10nParseDiagnostic>,
    #[serde(default)]
    pub files_loaded: Vec<String>,
}

impl L10nCatalog {
    /// Merge a parsed single-locale `L10nFile` into this catalog.
    pub fn merge_file(&mut self, file: L10nFile) {
        self.files_loaded.push(file.source_file.clone());
        let locale_map = self.locales.entry(file.locale.clone()).or_default();
        for (k, entry) in file.entries {
            if !entry.translatable {
                self.non_translatable_keys.insert(k.clone());
            }
            if let Some(ref c) = entry.comment {
                self.comments.entry(k.clone()).or_insert_with(|| c.clone());
            }
            if let Some(existing) = locale_map.get(&k) {
                self.duplicates.push(L10nDuplicateKey {
                    key: k.clone(),
                    locale: file.locale.clone(),
                    source_file: entry.source_file.clone(),
                    first_line: existing.line,
                    duplicate_line: entry.line,
                });
            }
            locale_map.insert(k, entry);
        }
        if !file.string_array_lengths.is_empty() {
            let arr_map = self
                .string_array_lengths
                .entry(file.locale.clone())
                .or_default();
            for (name, len) in file.string_array_lengths {
                arr_map.insert(name, len);
            }
        }
        if !file.plural_categories.is_empty() {
            let pl_map = self.plural_categories.entry(file.locale).or_default();
            for (name, cats) in file.plural_categories {
                pl_map.entry(name).or_default().extend(cats);
            }
        }
        self.duplicates.extend(file.duplicates);
        self.parse_diagnostics.extend(file.parse_diagnostics);
    }

    /// Merge another `L10nCatalog` (for instance a parsed `.xcstrings` catalog) into this catalog.
    pub fn merge_catalog(&mut self, other: L10nCatalog) {
        if self.source_language.is_none() {
            self.source_language = other.source_language;
        }
        self.files_loaded.extend(other.files_loaded);
        for (locale, entries) in other.locales {
            let dest = self.locales.entry(locale.clone()).or_default();
            for (k, entry) in entries {
                if !entry.translatable {
                    self.non_translatable_keys.insert(k.clone());
                }
                if let Some(ref c) = entry.comment {
                    self.comments.entry(k.clone()).or_insert_with(|| c.clone());
                }
                if let Some(existing) = dest.get(&k) {
                    self.duplicates.push(L10nDuplicateKey {
                        key: k.clone(),
                        locale: locale.clone(),
                        source_file: entry.source_file.clone(),
                        first_line: existing.line,
                        duplicate_line: entry.line,
                    });
                }
                dest.insert(k, entry);
            }
        }
        for (locale, arrs) in other.string_array_lengths {
            self.string_array_lengths
                .entry(locale)
                .or_default()
                .extend(arrs);
        }
        for (locale, pls) in other.plural_categories {
            let dest = self.plural_categories.entry(locale).or_default();
            for (k, cats) in pls {
                dest.entry(k).or_default().extend(cats);
            }
        }
        self.non_translatable_keys
            .extend(other.non_translatable_keys);
        self.stale_keys.extend(other.stale_keys);
        for (k, c) in other.comments {
            self.comments.entry(k).or_insert(c);
        }
        self.duplicates.extend(other.duplicates);
        self.parse_diagnostics.extend(other.parse_diagnostics);
    }
}

// ---------------------------------------------------------------------------
// Format Specifier Extraction & Compatibility Engine
// ---------------------------------------------------------------------------

/// Canonical argument type family for crash-detection comparison across locales.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FormatArgType {
    /// Objective-C/Swift object (`%@`) or Android/Java string (`%s`, `%S`).
    Object,
    /// C string (`%s` on iOS — incompatible with `%@` `NSObject*`).
    CString,
    /// 32-bit signed integer (`%d`, `%i`).
    Int32,
    /// 64-bit / long signed integer (`%ld`, `%lld`, `%zd`, `%qd`).
    Int64,
    /// 32-bit unsigned integer (`%u`, `%x`, `%X`, `%o`).
    UInt32,
    /// 64-bit / long unsigned integer (`%lu`, `%llu`, `%lx`, `%zu`).
    UInt64,
    /// Floating-point number (`%f`, `%e`, `%g`, `%a`).
    Float,
    /// Single character (`%c`, `%C`).
    Char,
    /// Raw pointer (`%p`).
    Pointer,
    /// Java/Android boolean (`%b`, `%B`).
    Boolean,
    /// Java/Android hashcode (`%h`, `%H`).
    HashCode,
    /// Java/Android date/time (`%tY`, `%tF`, etc.).
    DateTime,
    /// Apple `.stringsdict` / `.xcstrings` localized variable substitution (`%#@var@`).
    LocalizedVar,
}

impl FormatArgType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Object => "object(%@/%s)",
            Self::CString => "c_string(%s)",
            Self::Int32 => "int32(%d)",
            Self::Int64 => "int64(%lld/%ld)",
            Self::UInt32 => "uint32(%u/%x)",
            Self::UInt64 => "uint64(%llu/%lx)",
            Self::Float => "float(%f)",
            Self::Char => "char(%c)",
            Self::Pointer => "pointer(%p)",
            Self::Boolean => "bool(%b)",
            Self::HashCode => "hash(%h)",
            Self::DateTime => "datetime(%t)",
            Self::LocalizedVar => "localized_var(%#@...@)",
        }
    }
}

/// Parsed printf/format placeholder inside a localized string.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FormatSpecifier {
    /// Raw matched token (e.g. `"%1$s"`, `"%2$.2f"`, `"%@"`, `"%#@items@"`).
    pub raw: String,
    /// 1-based argument slot index (explicit `N$` or implicit sequential counter).
    pub position: usize,
    /// Whether the placeholder used an explicit positional index (`1$`, `2$`, ...).
    pub explicit_position: bool,
    /// Canonical argument type used for cross-locale crash detection.
    pub arg_type: FormatArgType,
    /// For Apple `%#@varName@`, stores `Some("varName")`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub localized_var_name: Option<String>,
}

/// Result of scanning a string for printf/format specifiers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FormatScanResult {
    pub specifiers: Vec<FormatSpecifier>,
    /// Invalid or dangling `%` tokens that can trigger runtime exceptions.
    pub invalid_tokens: Vec<String>,
    /// True when the string mixes explicit positional (`%1$s`) and implicit (`%d`) placeholders.
    pub has_mixed_positional: bool,
    /// True when an Android string has >= 2 non-positional placeholders (reordering hazard).
    pub has_non_positional_multiple: bool,
}

/// Extract all printf/Objective-C/Java format specifiers from `text`.
///
/// Recognizes:
/// - Escaped `%%` (ignored as literal percent)
/// - Apple `.stringsdict` / `.xcstrings` variable placeholders `%#@varName@`
/// - Positional indices `1$`, `2$`, ...
/// - Flags (`-`, `+`, ` `, `#`, `0`, `'`, `,`, `(`), width, `.precision`, length modifiers (`hh`, `h`, `ll`, `l`, `q`, `L`, `z`, `t`, `j`)
/// - Conversions (`@`, `d`, `i`, `D`, `u`, `U`, `o`, `O`, `x`, `X`, `f`, `F`, `e`, `E`, `g`, `G`, `a`, `A`, `c`, `C`, `s`, `S`, `p`, `b`, `B`, `h`, `H`, `t<ch>`, `T<ch>`)
/// - Flags invalid/dangling `%` tokens rather than silently ignoring them.
pub fn extract_format_specifiers(text: &str, platform: L10nPlatform) -> FormatScanResult {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut idx = 0usize;
    let mut implicit_pos = 0usize;
    let mut result = FormatScanResult::default();
    let mut seen_explicit = false;
    let mut seen_implicit = false;

    while idx < len {
        if bytes.get(idx) != Some(&b'%') {
            idx += 1;
            continue;
        }
        let start = idx;
        idx += 1;
        if idx >= len {
            result.invalid_tokens.push("%".to_string());
            break;
        }
        let next = match bytes.get(idx) {
            Some(&b) => b,
            None => break,
        };
        // Literal %%
        if next == b'%' {
            idx += 1;
            continue;
        }
        // Java newline %n (takes no argument)
        if platform == L10nPlatform::Android && next == b'n' {
            idx += 1;
            continue;
        }
        // Apple localized variable substitution: %#@varName@ or %1$#@varName@
        if next == b'#' && bytes.get(idx + 1) == Some(&b'@') {
            let name_start = idx + 2;
            let mut scan = name_start;
            while scan < len && bytes.get(scan) != Some(&b'@') {
                scan += 1;
            }
            if scan < len && scan > name_start {
                let var_name = text.get(name_start..scan).unwrap_or("").to_string();
                let raw = text.get(start..=scan).unwrap_or("").to_string();
                implicit_pos += 1;
                result.specifiers.push(FormatSpecifier {
                    raw,
                    position: implicit_pos,
                    explicit_position: false,
                    arg_type: FormatArgType::LocalizedVar,
                    localized_var_name: Some(var_name),
                });
                idx = scan + 1;
                continue;
            } else {
                result
                    .invalid_tokens
                    .push(text.get(start..).unwrap_or("%#@").to_string());
                break;
            }
        }

        // Optional positional parameter: <digits>$
        let mut explicit_pos: Option<usize> = None;
        let digit_start = idx;
        while idx < len && bytes.get(idx).is_some_and(u8::is_ascii_digit) {
            idx += 1;
        }
        if idx > digit_start && bytes.get(idx) == Some(&b'$') {
            let num_str = text.get(digit_start..idx).unwrap_or("");
            if let Ok(pos) = num_str.parse::<usize>() {
                if pos > 0 {
                    explicit_pos = Some(pos);
                } else {
                    result
                        .invalid_tokens
                        .push(text.get(start..=idx).unwrap_or("%0$").to_string());
                    idx += 1;
                    continue;
                }
            }
            idx += 1; // skip '$'

            // Positional Apple localized variable: %1$#@varName@
            if bytes.get(idx) == Some(&b'#') && bytes.get(idx + 1) == Some(&b'@') {
                let name_start = idx + 2;
                let mut scan = name_start;
                while scan < len && bytes.get(scan) != Some(&b'@') {
                    scan += 1;
                }
                if scan < len && scan > name_start {
                    let var_name = text.get(name_start..scan).unwrap_or("").to_string();
                    let raw = text.get(start..=scan).unwrap_or("").to_string();
                    let pos = explicit_pos.unwrap_or(1);
                    result.specifiers.push(FormatSpecifier {
                        raw,
                        position: pos,
                        explicit_position: true,
                        arg_type: FormatArgType::LocalizedVar,
                        localized_var_name: Some(var_name),
                    });
                    idx = scan + 1;
                    continue;
                }
            }
        } else {
            // Rewind digits — they might be width (e.g. %02d)
            idx = digit_start;
        }

        // Optional flags
        while idx < len {
            let Some(&b) = bytes.get(idx) else { break };
            if matches!(b, b'-' | b'+' | b' ' | b'#' | b'0' | b'\'' | b',' | b'(') {
                // Note: a space followed immediately by non-format text like "50% off" is a stray %!
                if b == b' ' {
                    let lookahead = bytes.get(idx + 1).copied();
                    let valid_after_space = lookahead.is_some_and(|nb| {
                        nb.is_ascii_digit()
                            || matches!(
                                nb,
                                b'+' | b'-'
                                    | b'#'
                                    | b'0'
                                    | b'.'
                                    | b'd'
                                    | b'i'
                                    | b'f'
                                    | b'F'
                                    | b'e'
                                    | b'E'
                                    | b'g'
                                    | b'G'
                                    | b'a'
                                    | b'A'
                            )
                    });
                    if !valid_after_space {
                        break;
                    }
                }
                idx += 1;
            } else {
                break;
            }
        }

        // Optional width (digits or '*')
        if bytes.get(idx) == Some(&b'*') {
            idx += 1;
        } else {
            while idx < len && bytes.get(idx).is_some_and(u8::is_ascii_digit) {
                idx += 1;
            }
        }

        // Optional precision: '.' followed by digits or '*'
        if bytes.get(idx) == Some(&b'.') {
            idx += 1;
            if bytes.get(idx) == Some(&b'*') {
                idx += 1;
            } else {
                while idx < len && bytes.get(idx).is_some_and(u8::is_ascii_digit) {
                    idx += 1;
                }
            }
        }

        // Optional C/Obj-C length modifier (hh, h, ll, l, q, L, z, t, j)
        let len_start = idx;
        if platform == L10nPlatform::Ios {
            if bytes.get(idx..idx + 2) == Some(b"hh") || bytes.get(idx..idx + 2) == Some(b"ll") {
                idx += 2;
            } else if bytes
                .get(idx)
                .is_some_and(|b| matches!(b, b'h' | b'l' | b'q' | b'L' | b'z' | b't' | b'j'))
            {
                idx += 1;
            }
        }
        let length_mod = text.get(len_start..idx).unwrap_or("");
        let is_64bit_int = matches!(length_mod, "l" | "ll" | "q" | "z" | "t" | "j");

        let Some(&conv) = bytes.get(idx) else {
            result
                .invalid_tokens
                .push(text.get(start..idx).unwrap_or("%").to_string());
            break;
        };

        let mut end_exclusive = idx + 1;
        let arg_type_opt = match conv {
            b'@' if platform == L10nPlatform::Ios => Some(FormatArgType::Object),
            b's' | b'S' => Some(match platform {
                L10nPlatform::Ios => FormatArgType::CString,
                L10nPlatform::Android => FormatArgType::Object,
            }),
            b'd' | b'i' | b'D' => Some(if platform == L10nPlatform::Ios && is_64bit_int {
                FormatArgType::Int64
            } else {
                FormatArgType::Int32
            }),
            b'u' | b'U' | b'o' | b'O' | b'x' | b'X' => {
                Some(if platform == L10nPlatform::Ios && is_64bit_int {
                    FormatArgType::UInt64
                } else {
                    FormatArgType::UInt32
                })
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => Some(FormatArgType::Float),
            b'c' | b'C' => Some(FormatArgType::Char),
            b'p' => Some(FormatArgType::Pointer),
            b'b' | b'B' if platform == L10nPlatform::Android => Some(FormatArgType::Boolean),
            b'h' | b'H' if platform == L10nPlatform::Android => Some(FormatArgType::HashCode),
            b't' | b'T' if platform == L10nPlatform::Android => {
                // Java date/time requires a conversion suffix char (e.g. %tY, %tm, %td)
                if bytes.get(idx + 1).is_some_and(u8::is_ascii_alphabetic) {
                    end_exclusive = idx + 2;
                    Some(FormatArgType::DateTime)
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(arg_type) = arg_type_opt {
            let (position, is_explicit) = match explicit_pos {
                Some(p) => {
                    seen_explicit = true;
                    (p, true)
                }
                None => {
                    seen_implicit = true;
                    implicit_pos += 1;
                    (implicit_pos, false)
                }
            };
            let raw = text.get(start..end_exclusive).unwrap_or("").to_string();
            result.specifiers.push(FormatSpecifier {
                raw,
                position,
                explicit_position: is_explicit,
                arg_type,
                localized_var_name: None,
            });
            idx = end_exclusive;
        } else {
            let bad_end = (idx + 1).min(len);
            let bad = text.get(start..bad_end).unwrap_or("%").to_string();
            result.invalid_tokens.push(bad);
            idx = bad_end;
        }
    }

    result.has_mixed_positional = seen_explicit && seen_implicit;
    let non_positional_count = result
        .specifiers
        .iter()
        .filter(|s| !s.explicit_position && s.arg_type != FormatArgType::LocalizedVar)
        .count();
    result.has_non_positional_multiple =
        platform == L10nPlatform::Android && non_positional_count >= 2;

    result
}

/// Build canonical argument-slot signature (`position -> FormatArgType`) for a format scan.
/// Returns `Err(conflict_description)` if the same positional index is used with two incompatible types.
pub fn format_signature(scan: &FormatScanResult) -> Result<BTreeMap<usize, FormatArgType>, String> {
    let mut sig: BTreeMap<usize, FormatArgType> = BTreeMap::new();
    for spec in &scan.specifiers {
        if let Some(&prev) = sig.get(&spec.position) {
            if prev != spec.arg_type {
                return Err(format!(
                    "conflicting format types for argument position {}: {} vs {} ({})",
                    spec.position,
                    prev.as_str(),
                    spec.arg_type.as_str(),
                    spec.raw
                ));
            }
        } else {
            sig.insert(spec.position, spec.arg_type);
        }
    }
    Ok(sig)
}

// ---------------------------------------------------------------------------
// 1. iOS `.strings` Parser (UTF-8 / UTF-16LE / UTF-16BE)
// ---------------------------------------------------------------------------

/// Decode `.strings` raw bytes supporting UTF-8 (with optional BOM), UTF-16LE BOM (`FF FE`),
/// and UTF-16BE BOM (`FE FF`).
pub fn decode_strings_bytes(bytes: &[u8]) -> Result<String, FastlaneError> {
    if bytes.len() > MAX_L10N_FILE_BYTES {
        return Err(FastlaneError::L10nError {
            message: format!(
                ".strings file size {} exceeds {} byte limit",
                bytes.len(),
                MAX_L10N_FILE_BYTES
            ),
        });
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let payload = bytes.get(2..).unwrap_or(&[]);
        if !payload.len().is_multiple_of(2) {
            return Err(FastlaneError::L10nError {
                message: "truncated UTF-16LE .strings file (odd byte count)".to_string(),
            });
        }
        let units: Vec<u16> = payload
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16(&units).map_err(|e| FastlaneError::L10nError {
            message: format!("invalid UTF-16LE sequence in .strings file: {e}"),
        });
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let payload = bytes.get(2..).unwrap_or(&[]);
        if !payload.len().is_multiple_of(2) {
            return Err(FastlaneError::L10nError {
                message: "truncated UTF-16BE .strings file (odd byte count)".to_string(),
            });
        }
        let units: Vec<u16> = payload
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16(&units).map_err(|e| FastlaneError::L10nError {
            message: format!("invalid UTF-16BE sequence in .strings file: {e}"),
        });
    }
    let slice = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        bytes.get(3..).unwrap_or(&[])
    } else {
        bytes
    };
    let text = std::str::from_utf8(slice).map_err(|e| FastlaneError::L10nError {
        message: format!("invalid UTF-8 in .strings file: {e}"),
    })?;
    Ok(text.to_string())
}

/// Parse an iOS `.strings` file from raw bytes (UTF-8 or UTF-16).
pub fn parse_ios_strings_bytes(
    bytes: &[u8],
    locale: &str,
    source_file: &str,
) -> Result<L10nFile, FastlaneError> {
    let text = decode_strings_bytes(bytes)?;
    parse_ios_strings(&text, locale, source_file)
}

/// Parse an iOS `.strings` file (`"key" = "value";`), preserving translator comments,
/// handling `\Uxxxx` Unicode escapes, and detecting duplicate keys with 1-based line numbers.
pub fn parse_ios_strings(
    input: &str,
    locale: &str,
    source_file: &str,
) -> Result<L10nFile, FastlaneError> {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut pos = 0usize;
    let mut line = 1usize;

    let mut entries: BTreeMap<String, L10nEntry> = BTreeMap::new();
    let mut duplicates: Vec<L10nDuplicateKey> = Vec::new();
    let mut pending_comment: Option<String> = None;

    let skip_ws_and_comments = |pos: &mut usize,
                                line: &mut usize,
                                pending_comment: &mut Option<String>|
     -> Result<(), FastlaneError> {
        loop {
            while *pos < len {
                let Some(&ch) = chars.get(*pos) else { break };
                if ch == '\n' {
                    *line += 1;
                    *pos += 1;
                } else if ch.is_whitespace() || ch == '\u{FEFF}' {
                    *pos += 1;
                } else {
                    break;
                }
            }
            if *pos + 1 < len && chars.get(*pos) == Some(&'/') && chars.get(*pos + 1) == Some(&'/')
            {
                *pos += 2;
                let start = *pos;
                while *pos < len && chars.get(*pos) != Some(&'\n') {
                    *pos += 1;
                }
                let raw: String = chars.get(start..*pos).unwrap_or(&[]).iter().collect();
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    *pending_comment = Some(trimmed.to_string());
                }
                continue;
            }
            if *pos + 1 < len && chars.get(*pos) == Some(&'/') && chars.get(*pos + 1) == Some(&'*')
            {
                let comment_line = *line;
                *pos += 2;
                let start = *pos;
                let mut closed = false;
                while *pos + 1 < len {
                    if chars.get(*pos) == Some(&'*') && chars.get(*pos + 1) == Some(&'/') {
                        let raw: String = chars.get(start..*pos).unwrap_or(&[]).iter().collect();
                        let trimmed = raw.trim();
                        if !trimmed.is_empty() {
                            *pending_comment = Some(trimmed.to_string());
                        }
                        *pos += 2;
                        closed = true;
                        break;
                    }
                    if chars.get(*pos) == Some(&'\n') {
                        *line += 1;
                    }
                    *pos += 1;
                }
                if !closed {
                    return Err(FastlaneError::L10nError {
                        message: format!(
                            "{source_file}:{comment_line}: unterminated block comment in .strings file"
                        ),
                    });
                }
                continue;
            }
            break;
        }
        Ok(())
    };

    let parse_strings_token = |pos: &mut usize,
                               line: &mut usize|
     -> Result<String, FastlaneError> {
        let start_line = *line;
        if chars.get(*pos) == Some(&'"') {
            *pos += 1;
            let mut out = String::new();
            while *pos < len {
                let Some(&ch) = chars.get(*pos) else { break };
                *pos += 1;
                match ch {
                    '"' => return Ok(out),
                    '\\' => {
                        let Some(&esc) = chars.get(*pos) else {
                            return Err(FastlaneError::L10nError {
                                message: format!(
                                    "{source_file}:{start_line}: trailing backslash in string literal"
                                ),
                            });
                        };
                        *pos += 1;
                        match esc {
                            '"' => out.push('"'),
                            '\\' => out.push('\\'),
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            'U' | 'u' => {
                                let hex_slice = chars.get(*pos..*pos + 4).ok_or_else(|| {
                                    FastlaneError::L10nError {
                                        message: format!(
                                            "{source_file}:{start_line}: truncated \\Uxxxx Unicode escape"
                                        ),
                                    }
                                })?;
                                let hex_str: String = hex_slice.iter().collect();
                                let code = u32::from_str_radix(&hex_str, 16).map_err(|_| {
                                    FastlaneError::L10nError {
                                        message: format!(
                                            "{source_file}:{start_line}: invalid \\U{hex_str} hex Unicode escape"
                                        ),
                                    }
                                })?;
                                *pos += 4;
                                if let Some(decoded) = char::from_u32(code) {
                                    out.push(decoded);
                                } else {
                                    return Err(FastlaneError::L10nError {
                                        message: format!(
                                            "{source_file}:{start_line}: invalid Unicode scalar \\U{hex_str}"
                                        ),
                                    });
                                }
                            }
                            '\n' => {
                                *line += 1;
                                out.push('\n');
                            }
                            other => out.push(other),
                        }
                    }
                    '\n' => {
                        *line += 1;
                        out.push('\n');
                    }
                    other => out.push(other),
                }
            }
            Err(FastlaneError::L10nError {
                message: format!(
                    "{source_file}:{start_line}: unterminated quoted string in .strings file"
                ),
            })
        } else {
            // Unquoted OpenStep identifier
            let mut out = String::new();
            while *pos < len {
                let Some(&ch) = chars.get(*pos) else { break };
                if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-' | '/' | '$') {
                    out.push(ch);
                    *pos += 1;
                } else {
                    break;
                }
            }
            if out.is_empty() {
                let bad = chars.get(*pos).copied().unwrap_or('\0');
                return Err(FastlaneError::L10nError {
                    message: format!(
                        "{source_file}:{start_line}: unexpected character '{bad}' in .strings file"
                    ),
                });
            }
            Ok(out)
        }
    };

    loop {
        skip_ws_and_comments(&mut pos, &mut line, &mut pending_comment)?;
        if pos >= len {
            break;
        }
        let entry_line = line;
        let key = parse_strings_token(&mut pos, &mut line)?;
        let mut ignored_comment = None;
        skip_ws_and_comments(&mut pos, &mut line, &mut ignored_comment)?;
        if chars.get(pos) != Some(&'=') {
            return Err(FastlaneError::L10nError {
                message: format!(
                    "{source_file}:{line}: expected '=' after key '{key}' in .strings file"
                ),
            });
        }
        pos += 1;
        skip_ws_and_comments(&mut pos, &mut line, &mut ignored_comment)?;
        let value = parse_strings_token(&mut pos, &mut line)?;
        skip_ws_and_comments(&mut pos, &mut line, &mut ignored_comment)?;
        if chars.get(pos) != Some(&';') {
            return Err(FastlaneError::L10nError {
                message: format!(
                    "{source_file}:{line}: expected ';' after value for key '{key}' in .strings file"
                ),
            });
        }
        pos += 1;

        let comment = pending_comment.take();
        if let Some(existing) = entries.get(&key) {
            duplicates.push(L10nDuplicateKey {
                key: key.clone(),
                locale: locale.to_string(),
                source_file: source_file.to_string(),
                first_line: existing.line,
                duplicate_line: Some(entry_line),
            });
        }
        entries.insert(
            key.clone(),
            L10nEntry {
                key,
                value,
                kind: L10nEntryKind::String,
                platform: L10nPlatform::Ios,
                source_file: source_file.to_string(),
                line: Some(entry_line),
                comment,
                translatable: true,
                formatted: true,
                state: L10nTranslationState::Translated,
            },
        );
    }

    Ok(L10nFile {
        platform: L10nPlatform::Ios,
        format: L10nFileFormat::IosStrings,
        locale: locale.to_string(),
        source_file: source_file.to_string(),
        entries,
        string_array_lengths: BTreeMap::new(),
        plural_categories: BTreeMap::new(),
        duplicates,
        parse_diagnostics: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// 2. iOS `.stringsdict` Parser (XML & binary `bplist00` Plural Rules)
// ---------------------------------------------------------------------------

/// Parse an iOS `.stringsdict` file from raw bytes (XML plist or binary `bplist00`).
pub fn parse_ios_stringsdict_bytes(
    bytes: &[u8],
    locale: &str,
    source_file: &str,
) -> Result<L10nFile, FastlaneError> {
    if bytes.len() > MAX_L10N_FILE_BYTES {
        return Err(FastlaneError::L10nError {
            message: format!(
                ".stringsdict size {} exceeds {} byte limit",
                bytes.len(),
                MAX_L10N_FILE_BYTES
            ),
        });
    }
    let (_fmt, plist) = parse_plist_bytes(bytes).map_err(|e| FastlaneError::L10nError {
        message: format!("invalid .stringsdict plist '{source_file}': {e}"),
    })?;
    let root = plist.as_dict().ok_or_else(|| FastlaneError::L10nError {
        message: format!("'{source_file}': .stringsdict root must be a plist <dict>"),
    })?;

    let mut entries = BTreeMap::new();
    let mut plural_categories: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut parse_diagnostics = Vec::new();

    for (top_key, top_val) in root {
        let Some(entry_dict) = top_val.as_dict() else {
            parse_diagnostics.push(L10nParseDiagnostic {
                severity: L10nSeverity::Error,
                code: "L10N_STRINGSDICT_INVALID_ENTRY".to_string(),
                locale: Some(locale.to_string()),
                key: Some(top_key.clone()),
                source_file: source_file.to_string(),
                line: None,
                message: format!(
                    "{locale}: .stringsdict key '{top_key}' must map to a <dict> containing NSStringLocalizedFormatKey"
                ),
            });
            continue;
        };

        let Some(format_str) = entry_dict
            .get("NSStringLocalizedFormatKey")
            .and_then(PlistValue::as_str)
        else {
            parse_diagnostics.push(L10nParseDiagnostic {
                severity: L10nSeverity::Error,
                code: "L10N_STRINGSDICT_MISSING_FORMAT_KEY".to_string(),
                locale: Some(locale.to_string()),
                key: Some(top_key.clone()),
                source_file: source_file.to_string(),
                line: None,
                message: format!(
                    "{locale}: .stringsdict key '{top_key}' is missing required NSStringLocalizedFormatKey"
                ),
            });
            continue;
        };

        // Record the top-level format key
        entries.insert(
            top_key.clone(),
            L10nEntry {
                key: top_key.clone(),
                value: format_str.to_string(),
                kind: L10nEntryKind::PluralFormat,
                platform: L10nPlatform::Ios,
                source_file: source_file.to_string(),
                line: None,
                comment: None,
                translatable: true,
                formatted: true,
                state: L10nTranslationState::Translated,
            },
        );

        // Verify every %#@var@ referenced by NSStringLocalizedFormatKey has a dict rule
        let fmt_scan = extract_format_specifiers(format_str, L10nPlatform::Ios);
        for spec in &fmt_scan.specifiers {
            if let Some(ref var_name) = spec.localized_var_name {
                if !entry_dict.contains_key(var_name) {
                    parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Error,
                        code: "L10N_STRINGSDICT_MISSING_VAR".to_string(),
                        locale: Some(locale.to_string()),
                        key: Some(top_key.clone()),
                        source_file: source_file.to_string(),
                        line: None,
                        message: format!(
                            "{locale}: .stringsdict key '{top_key}' references '%#@{var_name}@' but no '{var_name}' rule dictionary exists"
                        ),
                    });
                }
            }
        }

        // Inspect variable rule dictionaries
        for (var_name, var_val) in entry_dict {
            if var_name == "NSStringLocalizedFormatKey" {
                continue;
            }
            let Some(var_dict) = var_val.as_dict() else {
                parse_diagnostics.push(L10nParseDiagnostic {
                    severity: L10nSeverity::Error,
                    code: "L10N_STRINGSDICT_INVALID_VAR_RULE".to_string(),
                    locale: Some(locale.to_string()),
                    key: Some(format!("{top_key}#{var_name}")),
                    source_file: source_file.to_string(),
                    line: None,
                    message: format!(
                        "{locale}: .stringsdict variable '{var_name}' under '{top_key}' must be a <dict>"
                    ),
                });
                continue;
            };

            let spec_type = var_dict
                .get("NSStringFormatSpecTypeKey")
                .and_then(PlistValue::as_str);

            if spec_type != Some("NSStringPluralRuleType")
                && spec_type != Some("NSStringVariableWidthRuleType")
            {
                parse_diagnostics.push(L10nParseDiagnostic {
                    severity: L10nSeverity::Error,
                    code: "L10N_STRINGSDICT_INVALID_SPEC_TYPE".to_string(),
                    locale: Some(locale.to_string()),
                    key: Some(format!("{top_key}#{var_name}")),
                    source_file: source_file.to_string(),
                    line: None,
                    message: format!(
                        "{locale}: .stringsdict '{top_key}#{var_name}' has missing or unknown NSStringFormatSpecTypeKey ({spec_type:?})"
                    ),
                });
            }

            if spec_type == Some("NSStringPluralRuleType") {
                if var_dict
                    .get("NSStringFormatValueTypeKey")
                    .and_then(PlistValue::as_str)
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                {
                    parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Error,
                        code: "L10N_STRINGSDICT_MISSING_VALUE_TYPE".to_string(),
                        locale: Some(locale.to_string()),
                        key: Some(format!("{top_key}#{var_name}")),
                        source_file: source_file.to_string(),
                        line: None,
                        message: format!(
                            "{locale}: .stringsdict plural rule '{top_key}#{var_name}' missing NSStringFormatValueTypeKey (e.g. 'd', 'ld', 'f')"
                        ),
                    });
                }

                let mut cats = BTreeSet::new();
                for (k, v) in var_dict {
                    if k == "NSStringFormatSpecTypeKey" || k == "NSStringFormatValueTypeKey" {
                        continue;
                    }
                    if VALID_PLURAL_CATEGORIES.contains(&k.as_str()) {
                        cats.insert(k.clone());
                        if let Some(s) = v.as_str() {
                            let full_key = format!("{top_key}#{var_name}.{k}");
                            entries.insert(
                                full_key.clone(),
                                L10nEntry {
                                    key: full_key,
                                    value: s.to_string(),
                                    kind: L10nEntryKind::PluralItem,
                                    platform: L10nPlatform::Ios,
                                    source_file: source_file.to_string(),
                                    line: None,
                                    comment: None,
                                    translatable: true,
                                    formatted: true,
                                    state: L10nTranslationState::Translated,
                                },
                            );
                        }
                    } else {
                        parse_diagnostics.push(L10nParseDiagnostic {
                            severity: L10nSeverity::Warning,
                            code: "L10N_STRINGSDICT_UNKNOWN_PLURAL_KEY".to_string(),
                            locale: Some(locale.to_string()),
                            key: Some(format!("{top_key}#{var_name}.{k}")),
                            source_file: source_file.to_string(),
                            line: None,
                            message: format!(
                                "{locale}: .stringsdict '{top_key}#{var_name}' contains unrecognized plural category '{k}'"
                            ),
                        });
                    }
                }

                if !cats.contains("other") {
                    parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Error,
                        code: "L10N_PLURALS_MISSING_OTHER".to_string(),
                        locale: Some(locale.to_string()),
                        key: Some(format!("{top_key}#{var_name}")),
                        source_file: source_file.to_string(),
                        line: None,
                        message: format!(
                            "{locale}: .stringsdict plural rule '{top_key}#{var_name}' is missing mandatory 'other' plural fallback"
                        ),
                    });
                }
                plural_categories.insert(format!("{top_key}#{var_name}"), cats);
            }
        }
    }

    Ok(L10nFile {
        platform: L10nPlatform::Ios,
        format: L10nFileFormat::IosStringsdict,
        locale: locale.to_string(),
        source_file: source_file.to_string(),
        entries,
        string_array_lengths: BTreeMap::new(),
        plural_categories,
        duplicates: Vec::new(),
        parse_diagnostics,
    })
}

/// Parse an XML `.stringsdict` string.
pub fn parse_ios_stringsdict_str(
    xml: &str,
    locale: &str,
    source_file: &str,
) -> Result<L10nFile, FastlaneError> {
    parse_ios_stringsdict_bytes(xml.as_bytes(), locale, source_file)
}

// ---------------------------------------------------------------------------
// 3. Xcode 15+ `Localizable.xcstrings` String Catalog JSON Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XcstringsRoot {
    #[serde(default)]
    source_language: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    strings: BTreeMap<String, XcstringsEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XcstringsEntry {
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    extraction_state: Option<String>,
    #[serde(default)]
    should_translate: Option<bool>,
    #[serde(default)]
    localizations: BTreeMap<String, XcstringsLocalization>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XcstringsLocalization {
    #[serde(default)]
    string_unit: Option<XcstringsStringUnit>,
    #[serde(default)]
    variations: Option<XcstringsVariations>,
    #[serde(default)]
    substitutions: BTreeMap<String, XcstringsSubstitution>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XcstringsStringUnit {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XcstringsVariations {
    #[serde(default)]
    plural: BTreeMap<String, XcstringsLocalization>,
    #[serde(default)]
    device: BTreeMap<String, XcstringsLocalization>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct XcstringsSubstitution {
    #[serde(default)]
    arg_num: Option<u32>,
    #[serde(default)]
    format_specifier: Option<String>,
    #[serde(default)]
    variations: Option<XcstringsVariations>,
}

fn parse_xcstrings_state(raw: Option<&str>) -> L10nTranslationState {
    match raw.unwrap_or("translated") {
        "translated" => L10nTranslationState::Translated,
        "needs_review" => L10nTranslationState::NeedsReview,
        "new" => L10nTranslationState::New,
        "stale" => L10nTranslationState::Stale,
        _ => L10nTranslationState::Translated,
    }
}

/// Parse an Xcode 15+ `Localizable.xcstrings` String Catalog JSON file into a multi-locale `L10nCatalog`.
pub fn parse_xcstrings(json: &str, source_file: &str) -> Result<L10nCatalog, FastlaneError> {
    if json.len() > MAX_L10N_FILE_BYTES {
        return Err(FastlaneError::L10nError {
            message: format!(
                ".xcstrings size {} exceeds {} byte limit",
                json.len(),
                MAX_L10N_FILE_BYTES
            ),
        });
    }
    let root: XcstringsRoot = serde_json::from_str(json).map_err(|e| FastlaneError::L10nError {
        message: format!("invalid .xcstrings JSON '{source_file}': {e}"),
    })?;

    let source_language = root
        .source_language
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| FastlaneError::L10nError {
            message: format!("'{source_file}': .xcstrings missing required 'sourceLanguage' field"),
        })?
        .to_string();

    let mut catalog = L10nCatalog {
        source_language: Some(source_language.clone()),
        files_loaded: vec![source_file.to_string()],
        ..L10nCatalog::default()
    };

    if let Some(ref ver) = root.version {
        if ver != "1.0" {
            catalog.parse_diagnostics.push(L10nParseDiagnostic {
                severity: L10nSeverity::Warning,
                code: "L10N_XCSTRINGS_UNSUPPORTED_VERSION".to_string(),
                locale: None,
                key: None,
                source_file: source_file.to_string(),
                line: None,
                message: format!(
                    "'{source_file}': unexpected .xcstrings schema version '{ver}' (expected '1.0')"
                ),
            });
        }
    }

    // Ensure source language always exists in catalog even if all strings omit explicit source localization
    catalog.locales.entry(source_language.clone()).or_default();

    for (key, entry) in root.strings {
        let translatable = entry.should_translate.unwrap_or(true);
        if !translatable {
            catalog.non_translatable_keys.insert(key.clone());
        }
        if entry.extraction_state.as_deref() == Some("stale") {
            catalog.stale_keys.insert(key.clone());
        }
        if let Some(ref c) = entry.comment {
            if !c.trim().is_empty() {
                catalog.comments.insert(key.clone(), c.clone());
            }
        }

        // In Xcode 15 String Catalogs, when a key has no explicit entry for `sourceLanguage`,
        // the key itself IS the source-language English string (unless it has variations/substitutions).
        let has_explicit_source = entry.localizations.contains_key(&source_language);
        if !has_explicit_source {
            catalog
                .locales
                .entry(source_language.clone())
                .or_default()
                .insert(
                    key.clone(),
                    L10nEntry {
                        key: key.clone(),
                        value: key.clone(),
                        kind: L10nEntryKind::String,
                        platform: L10nPlatform::Ios,
                        source_file: source_file.to_string(),
                        line: None,
                        comment: entry.comment.clone(),
                        translatable,
                        formatted: true,
                        state: L10nTranslationState::Translated,
                    },
                );
        }

        for (locale, loc) in entry.localizations {
            insert_xcstrings_localization(
                &mut catalog,
                &locale,
                &key,
                &loc,
                entry.comment.as_deref(),
                translatable,
                source_file,
                L10nEntryKind::String,
                0,
            );
        }
    }

    Ok(catalog)
}

#[allow(clippy::too_many_arguments)]
fn insert_xcstrings_localization(
    catalog: &mut L10nCatalog,
    locale: &str,
    key: &str,
    loc: &XcstringsLocalization,
    comment: Option<&str>,
    translatable: bool,
    source_file: &str,
    default_kind: L10nEntryKind,
    depth: usize,
) {
    if depth >= 8 {
        return;
    }

    if let Some(ref unit) = loc.string_unit {
        let state = parse_xcstrings_state(unit.state.as_deref());
        let kind = if !loc.substitutions.is_empty() {
            L10nEntryKind::PluralFormat
        } else {
            default_kind
        };
        catalog
            .locales
            .entry(locale.to_string())
            .or_default()
            .insert(
                key.to_string(),
                L10nEntry {
                    key: key.to_string(),
                    value: unit.value.clone(),
                    kind,
                    platform: L10nPlatform::Ios,
                    source_file: source_file.to_string(),
                    line: None,
                    comment: comment.map(String::from),
                    translatable,
                    formatted: true,
                    state,
                },
            );
    }

    if let Some(ref variations) = loc.variations {
        if !variations.plural.is_empty() {
            let mut cats = BTreeSet::new();
            for (cat, sub_loc) in &variations.plural {
                if VALID_PLURAL_CATEGORIES.contains(&cat.as_str()) {
                    cats.insert(cat.clone());
                } else {
                    catalog.parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Warning,
                        code: "L10N_XCSTRINGS_UNKNOWN_PLURAL_KEY".to_string(),
                        locale: Some(locale.to_string()),
                        key: Some(format!("{key}.{cat}")),
                        source_file: source_file.to_string(),
                        line: None,
                        message: format!(
                            "{locale}: .xcstrings key '{key}' has unknown plural category '{cat}'"
                        ),
                    });
                }
                let sub_key = format!("{key}#plural.{cat}");
                insert_xcstrings_localization(
                    catalog,
                    locale,
                    &sub_key,
                    sub_loc,
                    comment,
                    translatable,
                    source_file,
                    L10nEntryKind::PluralItem,
                    depth + 1,
                );
            }
            if !cats.contains("other") {
                catalog.parse_diagnostics.push(L10nParseDiagnostic {
                    severity: L10nSeverity::Error,
                    code: "L10N_PLURALS_MISSING_OTHER".to_string(),
                    locale: Some(locale.to_string()),
                    key: Some(key.to_string()),
                    source_file: source_file.to_string(),
                    line: None,
                    message: format!(
                        "{locale}: .xcstrings plural variation for '{key}' is missing mandatory 'other' category"
                    ),
                });
            }
            catalog
                .plural_categories
                .entry(locale.to_string())
                .or_default()
                .insert(key.to_string(), cats);
        }

        for (dev, sub_loc) in &variations.device {
            if !VALID_XCSTRINGS_DEVICES.contains(&dev.as_str()) {
                catalog.parse_diagnostics.push(L10nParseDiagnostic {
                    severity: L10nSeverity::Warning,
                    code: "L10N_XCSTRINGS_UNKNOWN_DEVICE_KEY".to_string(),
                    locale: Some(locale.to_string()),
                    key: Some(format!("{key}#device.{dev}")),
                    source_file: source_file.to_string(),
                    line: None,
                    message: format!(
                        "{locale}: .xcstrings key '{key}' has unknown device variation '{dev}'"
                    ),
                });
            }
            let sub_key = format!("{key}#device.{dev}");
            insert_xcstrings_localization(
                catalog,
                locale,
                &sub_key,
                sub_loc,
                comment,
                translatable,
                source_file,
                L10nEntryKind::DeviceVariation,
                depth + 1,
            );
        }
    }

    // Xcode 15 multi-variable substitutions (%#@varName@)
    for (sub_name, sub) in &loc.substitutions {
        let _arg_num = sub.arg_num;
        let _fmt_spec = sub.format_specifier.as_deref();
        if let Some(ref sub_vars) = sub.variations {
            if !sub_vars.plural.is_empty() {
                let mut cats = BTreeSet::new();
                for (cat, sub_loc) in &sub_vars.plural {
                    if VALID_PLURAL_CATEGORIES.contains(&cat.as_str()) {
                        cats.insert(cat.clone());
                    }
                    let sub_key = format!("{key}#{sub_name}.{cat}");
                    insert_xcstrings_localization(
                        catalog,
                        locale,
                        &sub_key,
                        sub_loc,
                        comment,
                        translatable,
                        source_file,
                        L10nEntryKind::PluralItem,
                        depth + 1,
                    );
                }
                if !cats.contains("other") {
                    catalog.parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Error,
                        code: "L10N_PLURALS_MISSING_OTHER".to_string(),
                        locale: Some(locale.to_string()),
                        key: Some(format!("{key}#{sub_name}")),
                        source_file: source_file.to_string(),
                        line: None,
                        message: format!(
                            "{locale}: .xcstrings substitution '{key}#{sub_name}' is missing mandatory 'other' category"
                        ),
                    });
                }
                catalog
                    .plural_categories
                    .entry(locale.to_string())
                    .or_default()
                    .insert(format!("{key}#{sub_name}"), cats);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Pure-Rust Safe XML DOM Parser (for Android `strings.xml` & XLIFF 1.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct XmlElement {
    pub tag: String,
    pub attrs: BTreeMap<String, String>,
    pub children: Vec<XmlNode>,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum XmlNode {
    Element(XmlElement),
    Text(String),
}

impl XmlElement {
    /// Recursively concatenate all text descendants (preserving `<xliff:g>` inner text).
    pub(crate) fn text_content(&self) -> String {
        let mut out = String::new();
        for child in &self.children {
            match child {
                XmlNode::Text(t) => out.push_str(t),
                XmlNode::Element(el) => out.push_str(&el.text_content()),
            }
        }
        out
    }

    pub(crate) fn child_elements(&self) -> impl Iterator<Item = &XmlElement> {
        self.children.iter().filter_map(|n| match n {
            XmlNode::Element(e) => Some(e),
            XmlNode::Text(_) => None,
        })
    }
}

pub(crate) fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'&') {
            if let Some(semi_rel) = input.get(idx..).and_then(|s| s.find(';')) {
                let entity = input.get(idx + 1..idx + semi_rel).unwrap_or("");
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    other if other.starts_with("#x") || other.starts_with("#X") => {
                        u32::from_str_radix(other.get(2..).unwrap_or(""), 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    other if other.starts_with('#') => other
                        .get(1..)
                        .unwrap_or("")
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32),
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    idx += semi_rel + 1;
                    continue;
                }
            }
        }
        if let Some(ch) = input.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(crate) fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn escape_xml_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn parse_xml_document(xml: &str, label: &str) -> Result<XmlElement, FastlaneError> {
    if xml.len() > MAX_L10N_FILE_BYTES {
        return Err(FastlaneError::L10nError {
            message: format!(
                "XML document '{label}' size {} exceeds {} byte limit",
                xml.len(),
                MAX_L10N_FILE_BYTES
            ),
        });
    }
    let src = xml.strip_prefix('\u{FEFF}').unwrap_or(xml);
    let mut parser = XmlParser {
        src,
        pos: 0,
        line: 1,
        label,
    };
    parser.parse_root()
}

struct XmlParser<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
    label: &'a str,
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn advance_bytes(&mut self, n: usize) {
        let slice = self.src.get(self.pos..self.pos + n).unwrap_or("");
        for b in slice.bytes() {
            if b == b'\n' {
                self.line += 1;
            }
        }
        self.pos += n;
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.advance_bytes(ch.len_utf8());
            } else {
                break;
            }
        }
    }

    fn skip_prolog_and_comments(&mut self) -> Result<(), FastlaneError> {
        loop {
            self.skip_ws();
            let r = self.rest();
            if r.starts_with("<?") {
                let end = r.find("?>").ok_or_else(|| FastlaneError::L10nError {
                    message: format!(
                        "{}:{}: unterminated XML processing instruction",
                        self.label, self.line
                    ),
                })?;
                self.advance_bytes(end + 2);
            } else if r.starts_with("<!--") {
                let end = r.find("-->").ok_or_else(|| FastlaneError::L10nError {
                    message: format!("{}:{}: unterminated XML comment", self.label, self.line),
                })?;
                self.advance_bytes(end + 3);
            } else if r.starts_with("<!DOCTYPE") {
                let end = r.find('>').ok_or_else(|| FastlaneError::L10nError {
                    message: format!("{}:{}: unterminated DOCTYPE", self.label, self.line),
                })?;
                self.advance_bytes(end + 1);
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_root(&mut self) -> Result<XmlElement, FastlaneError> {
        self.skip_prolog_and_comments()?;
        if !self.rest().starts_with('<') || self.rest().starts_with("</") {
            return Err(FastlaneError::L10nError {
                message: format!("{}:{}: expected root XML element", self.label, self.line),
            });
        }
        let root = self.parse_element(0)?;
        self.skip_prolog_and_comments()?;
        if !self.rest().is_empty() {
            return Err(FastlaneError::L10nError {
                message: format!(
                    "{}:{}: unexpected trailing content after root element </{}>",
                    self.label, self.line, root.tag
                ),
            });
        }
        Ok(root)
    }

    fn parse_name(&mut self) -> Result<String, FastlaneError> {
        let r = self.rest();
        let mut byte_len = 0usize;
        for ch in r.chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.') {
                byte_len += ch.len_utf8();
            } else {
                break;
            }
        }
        if byte_len == 0 {
            return Err(FastlaneError::L10nError {
                message: format!("{}:{}: expected XML identifier", self.label, self.line),
            });
        }
        let name = r.get(..byte_len).unwrap_or("").to_string();
        self.advance_bytes(byte_len);
        Ok(name)
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlElement, FastlaneError> {
        if depth >= MAX_L10N_XML_DEPTH {
            return Err(FastlaneError::L10nError {
                message: format!(
                    "{}:{}: XML nesting depth exceeded limit ({MAX_L10N_XML_DEPTH})",
                    self.label, self.line
                ),
            });
        }
        let start_line = self.line;
        if !self.rest().starts_with('<') {
            return Err(FastlaneError::L10nError {
                message: format!("{}:{}: expected '<'", self.label, self.line),
            });
        }
        self.advance_bytes(1);
        let tag = self.parse_name()?;
        let mut attrs = BTreeMap::new();

        loop {
            self.skip_ws();
            let r = self.rest();
            if r.starts_with("/>") {
                self.advance_bytes(2);
                return Ok(XmlElement {
                    tag,
                    attrs,
                    children: Vec::new(),
                    line: start_line,
                });
            }
            if r.starts_with('>') {
                self.advance_bytes(1);
                break;
            }
            if r.is_empty() {
                return Err(FastlaneError::L10nError {
                    message: format!(
                        "{}:{}: unexpected EOF inside opening tag <{tag}>",
                        self.label, start_line
                    ),
                });
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err(FastlaneError::L10nError {
                    message: format!(
                        "{}:{}: expected '=' after attribute '{attr_name}' on <{tag}>",
                        self.label, self.line
                    ),
                });
            }
            self.advance_bytes(1);
            self.skip_ws();
            let quote = match self.rest().as_bytes().first().copied() {
                Some(b'"') => '"',
                Some(b'\'') => '\'',
                _ => {
                    return Err(FastlaneError::L10nError {
                        message: format!(
                            "{}:{}: expected quoted value for attribute '{attr_name}' on <{tag}>",
                            self.label, self.line
                        ),
                    });
                }
            };
            self.advance_bytes(1);
            let val_rest = self.rest();
            let end_q = val_rest
                .find(quote)
                .ok_or_else(|| FastlaneError::L10nError {
                    message: format!(
                        "{}:{}: unterminated attribute '{attr_name}' value on <{tag}>",
                        self.label, self.line
                    ),
                })?;
            let raw_val = val_rest.get(..end_q).unwrap_or("");
            let decoded_val = decode_xml_entities(raw_val);
            self.advance_bytes(end_q + 1);
            attrs.insert(attr_name, decoded_val);
        }

        let mut children = Vec::new();
        loop {
            let r = self.rest();
            if r.is_empty() {
                return Err(FastlaneError::L10nError {
                    message: format!(
                        "{}:{}: unclosed XML element <{tag}>",
                        self.label, start_line
                    ),
                });
            }
            if r.starts_with("</") {
                self.advance_bytes(2);
                let close_tag = self.parse_name()?;
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return Err(FastlaneError::L10nError {
                        message: format!(
                            "{}:{}: expected '>' after closing tag </{close_tag}>",
                            self.label, self.line
                        ),
                    });
                }
                self.advance_bytes(1);
                if close_tag != tag {
                    return Err(FastlaneError::L10nError {
                        message: format!(
                            "{}:{}: mismatched XML closing tag </{close_tag}> for <{tag}> (opened at line {start_line})",
                            self.label, self.line
                        ),
                    });
                }
                break;
            }
            if r.starts_with("<!--") {
                let end = r.find("-->").ok_or_else(|| FastlaneError::L10nError {
                    message: format!("{}:{}: unterminated XML comment", self.label, self.line),
                })?;
                self.advance_bytes(end + 3);
                continue;
            }
            if r.starts_with("<![CDATA[") {
                let end = r.find("]]>").ok_or_else(|| FastlaneError::L10nError {
                    message: format!("{}:{}: unterminated CDATA section", self.label, self.line),
                })?;
                let text = r.get(9..end).unwrap_or("").to_string();
                self.advance_bytes(end + 3);
                children.push(XmlNode::Text(text));
                continue;
            }
            if r.starts_with("<?") {
                let end = r.find("?>").ok_or_else(|| FastlaneError::L10nError {
                    message: format!(
                        "{}:{}: unterminated processing instruction",
                        self.label, self.line
                    ),
                })?;
                self.advance_bytes(end + 2);
                continue;
            }
            if r.starts_with('<') {
                let child = self.parse_element(depth + 1)?;
                children.push(XmlNode::Element(child));
                continue;
            }
            let next_lt = r.find('<').unwrap_or(r.len());
            let raw_text = r.get(..next_lt).unwrap_or("");
            let decoded = decode_xml_entities(raw_text);
            self.advance_bytes(next_lt);
            children.push(XmlNode::Text(decoded));
        }

        Ok(XmlElement {
            tag,
            attrs,
            children,
            line: start_line,
        })
    }
}

// ---------------------------------------------------------------------------
// 5. Android `res/values*/strings.xml` Parser
// ---------------------------------------------------------------------------

/// Unescape Android XML string literals (`\'`, `\"`, `\\`, `\n`, `\t`, `\uXXXX`, and outer quotes).
fn unescape_android_xml_string(raw: &str) -> String {
    let trimmed = raw.trim();
    // Strip wrapping double quotes if Android used them to preserve leading/trailing whitespace
    let body = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed.get(1..trimmed.len() - 1).unwrap_or(trimmed)
    } else {
        trimmed
    };
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut idx = 0usize;
    while idx < chars.len() {
        let Some(&ch) = chars.get(idx) else { break };
        if ch == '\\' && idx + 1 < chars.len() {
            let next = chars.get(idx + 1).copied().unwrap_or('\\');
            match next {
                '\'' => {
                    out.push('\'');
                    idx += 2;
                }
                '"' => {
                    out.push('"');
                    idx += 2;
                }
                '\\' => {
                    out.push('\\');
                    idx += 2;
                }
                'n' => {
                    out.push('\n');
                    idx += 2;
                }
                't' => {
                    out.push('\t');
                    idx += 2;
                }
                'u' => {
                    if let Some(hex_slice) = chars.get(idx + 2..idx + 6) {
                        let hex_str: String = hex_slice.iter().collect();
                        if let Ok(code) = u32::from_str_radix(&hex_str, 16) {
                            if let Some(decoded) = char::from_u32(code) {
                                out.push(decoded);
                                idx += 6;
                                continue;
                            }
                        }
                    }
                    out.push(ch);
                    idx += 1;
                }
                other => {
                    out.push(other);
                    idx += 2;
                }
            }
        } else {
            out.push(ch);
            idx += 1;
        }
    }
    out
}

/// Infer BCP-47 locale tag from an Android `res/values*` directory name:
/// - `"values"` -> `Some("en")` (or caller-provided default base locale)
/// - `"values-fr"` -> `Some("fr")`
/// - `"values-fr-rCA"` -> `Some("fr-CA")`
/// - `"values-zh-rCN"` -> `Some("zh-CN")`
/// - `"values-b+sr+Latn"` -> `Some("sr-Latn")`
/// - `"values-night"` / `"values-v31"` -> `None` (non-locale qualifier)
pub fn locale_from_android_values_dir(dir_name: &str, default_locale: &str) -> Option<String> {
    if dir_name == "values" {
        return Some(default_locale.to_string());
    }
    let suffix = dir_name.strip_prefix("values-")?;
    let parts: Vec<&str> = suffix.split('-').collect();
    let first = *parts.first()?;

    // BCP-47 Android qualifier: values-b+sr+Latn or values-b+zh+Hans+CN
    if let Some(bcp) = first.strip_prefix("b+") {
        let tags: Vec<&str> = bcp.split('+').filter(|s| !s.is_empty()).collect();
        if !tags.is_empty() {
            return Some(tags.join("-"));
        }
        return None;
    }

    // Standard 2- or 3-letter ISO 639 language tag (all ASCII lowercase letters)
    let is_lang = (first.len() == 2 || first.len() == 3)
        && first.bytes().all(|b| b.is_ascii_lowercase())
        && !matches!(
            first,
            "car" | "key" | "nav" | "not" | "ldrtl" | "ldltr" | "any"
        );
    if !is_lang {
        return None;
    }

    if let Some(&second) = parts.get(1) {
        if let Some(region) = second.strip_prefix('r') {
            if (region.len() == 2 && region.bytes().all(|b| b.is_ascii_uppercase()))
                || (region.len() == 3 && region.bytes().all(|b| b.is_ascii_digit()))
            {
                return Some(format!("{first}-{region}"));
            }
        }
    }

    Some(first.to_string())
}

/// Infer locale tag from an iOS `*.lproj` directory name (e.g. `"en.lproj"` -> `Some("en")`).
pub fn locale_from_ios_lproj_dir(dir_name: &str) -> Option<String> {
    let stripped = dir_name.strip_suffix(".lproj")?;
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

/// Parse an Android `res/values*/strings.xml` file (`<string>`, `<plurals>`, `<string-array>`).
pub fn parse_android_strings_xml(
    xml: &str,
    locale: &str,
    source_file: &str,
) -> Result<L10nFile, FastlaneError> {
    let root = parse_xml_document(xml, source_file)?;
    if root.tag != "resources" {
        return Err(FastlaneError::L10nError {
            message: format!(
                "'{source_file}': expected root <resources> tag in Android strings.xml, got <{}>",
                root.tag
            ),
        });
    }

    let mut entries: BTreeMap<String, L10nEntry> = BTreeMap::new();
    let mut string_array_lengths: BTreeMap<String, usize> = BTreeMap::new();
    let mut plural_categories: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut duplicates: Vec<L10nDuplicateKey> = Vec::new();
    let mut parse_diagnostics: Vec<L10nParseDiagnostic> = Vec::new();
    let mut seen_plurals: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen_arrays: BTreeMap<String, usize> = BTreeMap::new();

    for child in root.child_elements() {
        match child.tag.as_str() {
            "string" => {
                let Some(name) = child
                    .attrs
                    .get("name")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                else {
                    parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Error,
                        code: "L10N_ANDROID_MISSING_NAME_ATTR".to_string(),
                        locale: Some(locale.to_string()),
                        key: None,
                        source_file: source_file.to_string(),
                        line: Some(child.line),
                        message: format!(
                            "{source_file}:{}: <string> element is missing required 'name' attribute",
                            child.line
                        ),
                    });
                    continue;
                };
                let translatable = child
                    .attrs
                    .get("translatable")
                    .map(|v| !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true);
                let formatted = child
                    .attrs
                    .get("formatted")
                    .map(|v| !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true);
                let value = unescape_android_xml_string(&child.text_content());

                if let Some(existing) = entries.get(name) {
                    duplicates.push(L10nDuplicateKey {
                        key: name.to_string(),
                        locale: locale.to_string(),
                        source_file: source_file.to_string(),
                        first_line: existing.line,
                        duplicate_line: Some(child.line),
                    });
                }
                entries.insert(
                    name.to_string(),
                    L10nEntry {
                        key: name.to_string(),
                        value,
                        kind: L10nEntryKind::String,
                        platform: L10nPlatform::Android,
                        source_file: source_file.to_string(),
                        line: Some(child.line),
                        comment: None,
                        translatable,
                        formatted,
                        state: L10nTranslationState::Translated,
                    },
                );
            }
            "plurals" => {
                let Some(name) = child
                    .attrs
                    .get("name")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                else {
                    parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Error,
                        code: "L10N_ANDROID_MISSING_NAME_ATTR".to_string(),
                        locale: Some(locale.to_string()),
                        key: None,
                        source_file: source_file.to_string(),
                        line: Some(child.line),
                        message: format!(
                            "{source_file}:{}: <plurals> element is missing required 'name' attribute",
                            child.line
                        ),
                    });
                    continue;
                };
                let translatable = child
                    .attrs
                    .get("translatable")
                    .map(|v| !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true);
                if let Some(&first_line) = seen_plurals.get(name) {
                    duplicates.push(L10nDuplicateKey {
                        key: format!("plurals:{name}"),
                        locale: locale.to_string(),
                        source_file: source_file.to_string(),
                        first_line: Some(first_line),
                        duplicate_line: Some(child.line),
                    });
                } else {
                    seen_plurals.insert(name.to_string(), child.line);
                }

                let mut cats = BTreeSet::new();
                for item in child.child_elements() {
                    if item.tag != "item" {
                        continue;
                    }
                    let Some(qty) = item
                        .attrs
                        .get("quantity")
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                    else {
                        parse_diagnostics.push(L10nParseDiagnostic {
                            severity: L10nSeverity::Error,
                            code: "L10N_PLURALS_MISSING_QUANTITY".to_string(),
                            locale: Some(locale.to_string()),
                            key: Some(name.to_string()),
                            source_file: source_file.to_string(),
                            line: Some(item.line),
                            message: format!(
                                "{source_file}:{}: <plurals name=\"{name}\"> <item> missing 'quantity' attribute",
                                item.line
                            ),
                        });
                        continue;
                    };
                    if !VALID_PLURAL_CATEGORIES.contains(&qty) {
                        parse_diagnostics.push(L10nParseDiagnostic {
                            severity: L10nSeverity::Error,
                            code: "L10N_PLURALS_INVALID_QUANTITY".to_string(),
                            locale: Some(locale.to_string()),
                            key: Some(format!("{name}#{qty}")),
                            source_file: source_file.to_string(),
                            line: Some(item.line),
                            message: format!(
                                "{source_file}:{}: <plurals name=\"{name}\"> has invalid quantity '{qty}' (expected zero/one/two/few/many/other)",
                                item.line
                            ),
                        });
                        continue;
                    }
                    let full_key = format!("{name}#plural.{qty}");
                    if !cats.insert(qty.to_string()) {
                        duplicates.push(L10nDuplicateKey {
                            key: full_key.clone(),
                            locale: locale.to_string(),
                            source_file: source_file.to_string(),
                            first_line: entries.get(&full_key).and_then(|e| e.line),
                            duplicate_line: Some(item.line),
                        });
                    }
                    let value = unescape_android_xml_string(&item.text_content());
                    entries.insert(
                        full_key.clone(),
                        L10nEntry {
                            key: full_key,
                            value,
                            kind: L10nEntryKind::PluralItem,
                            platform: L10nPlatform::Android,
                            source_file: source_file.to_string(),
                            line: Some(item.line),
                            comment: None,
                            translatable,
                            formatted: true,
                            state: L10nTranslationState::Translated,
                        },
                    );
                }

                if !cats.contains("other") {
                    parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Error,
                        code: "L10N_PLURALS_MISSING_OTHER".to_string(),
                        locale: Some(locale.to_string()),
                        key: Some(name.to_string()),
                        source_file: source_file.to_string(),
                        line: Some(child.line),
                        message: format!(
                            "{locale}: <plurals name=\"{name}\"> is missing mandatory quantity=\"other\" fallback"
                        ),
                    });
                }
                plural_categories.insert(name.to_string(), cats);
            }
            "string-array" => {
                let Some(name) = child
                    .attrs
                    .get("name")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                else {
                    parse_diagnostics.push(L10nParseDiagnostic {
                        severity: L10nSeverity::Error,
                        code: "L10N_ANDROID_MISSING_NAME_ATTR".to_string(),
                        locale: Some(locale.to_string()),
                        key: None,
                        source_file: source_file.to_string(),
                        line: Some(child.line),
                        message: format!(
                            "{source_file}:{}: <string-array> element is missing required 'name' attribute",
                            child.line
                        ),
                    });
                    continue;
                };
                let translatable = child
                    .attrs
                    .get("translatable")
                    .map(|v| !v.eq_ignore_ascii_case("false"))
                    .unwrap_or(true);
                if let Some(&first_line) = seen_arrays.get(name) {
                    duplicates.push(L10nDuplicateKey {
                        key: format!("string-array:{name}"),
                        locale: locale.to_string(),
                        source_file: source_file.to_string(),
                        first_line: Some(first_line),
                        duplicate_line: Some(child.line),
                    });
                } else {
                    seen_arrays.insert(name.to_string(), child.line);
                }

                let mut item_idx = 0usize;
                for item in child.child_elements() {
                    if item.tag != "item" {
                        continue;
                    }
                    let full_key = format!("{name}[{item_idx}]");
                    let value = unescape_android_xml_string(&item.text_content());
                    entries.insert(
                        full_key.clone(),
                        L10nEntry {
                            key: full_key,
                            value,
                            kind: L10nEntryKind::StringArrayItem,
                            platform: L10nPlatform::Android,
                            source_file: source_file.to_string(),
                            line: Some(item.line),
                            comment: None,
                            translatable,
                            formatted: true,
                            state: L10nTranslationState::Translated,
                        },
                    );
                    item_idx += 1;
                }
                string_array_lengths.insert(name.to_string(), item_idx);
            }
            _ => {}
        }
    }

    Ok(L10nFile {
        platform: L10nPlatform::Android,
        format: L10nFileFormat::AndroidStringsXml,
        locale: locale.to_string(),
        source_file: source_file.to_string(),
        entries,
        string_array_lengths,
        plural_categories,
        duplicates,
        parse_diagnostics,
    })
}

// ---------------------------------------------------------------------------
// 6. Auto-Loading from In-Memory Map or Disk Directory
// ---------------------------------------------------------------------------

/// Load a multi-locale `L10nCatalog` from an in-memory map of `relative_path -> raw_bytes`.
///
/// Recognizes:
/// - `*.xcstrings`
/// - `*.lproj/*.strings` (or `*.strings` with `default_locale`)
/// - `*.lproj/*.stringsdict` (or `*.stringsdict` with `default_locale`)
/// - `values*/strings.xml` (or `*/strings.xml`)
pub fn load_l10n_from_map(
    files: &BTreeMap<String, Vec<u8>>,
    default_locale: &str,
) -> Result<L10nCatalog, FastlaneError> {
    let mut catalog = L10nCatalog::default();
    for (rel_path, bytes) in files {
        let normalized = rel_path.trim_start_matches("./").replace('\\', "/");
        if normalized.ends_with(".xcstrings") {
            let text = std::str::from_utf8(bytes).map_err(|e| FastlaneError::L10nError {
                message: format!("'{normalized}': invalid UTF-8 in .xcstrings: {e}"),
            })?;
            let sub = parse_xcstrings(text, &normalized)?;
            catalog.merge_catalog(sub);
        } else if normalized.ends_with(".strings") {
            let locale = infer_ios_locale_from_path(&normalized, default_locale);
            let file = parse_ios_strings_bytes(bytes, &locale, &normalized)?;
            catalog.merge_file(file);
        } else if normalized.ends_with(".stringsdict") {
            let locale = infer_ios_locale_from_path(&normalized, default_locale);
            let file = parse_ios_stringsdict_bytes(bytes, &locale, &normalized)?;
            catalog.merge_file(file);
        } else if normalized.ends_with(".xml") && is_android_strings_xml_path(&normalized) {
            if let Some(locale) = infer_android_locale_from_path(&normalized, default_locale) {
                let text = std::str::from_utf8(bytes).map_err(|e| FastlaneError::L10nError {
                    message: format!("'{normalized}': invalid UTF-8 in Android strings.xml: {e}"),
                })?;
                let file = parse_android_strings_xml(text, &locale, &normalized)?;
                catalog.merge_file(file);
            }
        }
    }
    if catalog.source_language.is_none() && catalog.locales.contains_key(default_locale) {
        catalog.source_language = Some(default_locale.to_string());
    }
    Ok(catalog)
}

fn infer_ios_locale_from_path(path: &str, default_locale: &str) -> String {
    for seg in path.split('/') {
        if let Some(loc) = locale_from_ios_lproj_dir(seg) {
            return if loc == "Base" {
                default_locale.to_string()
            } else {
                loc
            };
        }
    }
    default_locale.to_string()
}

fn is_android_strings_xml_path(path: &str) -> bool {
    let fname = path.rsplit('/').next().unwrap_or(path);
    fname == "strings.xml"
        || path
            .split('/')
            .any(|seg| seg == "values" || seg.starts_with("values-"))
}

fn infer_android_locale_from_path(path: &str, default_locale: &str) -> Option<String> {
    for seg in path.split('/').rev().skip(1) {
        if seg == "values" || seg.starts_with("values-") {
            return locale_from_android_values_dir(seg, default_locale);
        }
    }
    Some(default_locale.to_string())
}

/// Recursively discover and load localization files from a directory or explicit file list.
pub fn load_l10n_from_paths(
    root_dir: Option<&Path>,
    explicit_files: &[PathBuf],
    default_locale: &str,
) -> Result<L10nCatalog, FastlaneError> {
    let mut file_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut visited = 0usize;

    if let Some(dir) = root_dir {
        if dir.is_file() {
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("strings")
                .to_string();
            file_map.insert(name, fs::read(dir)?);
        } else if dir.is_dir() {
            collect_l10n_files_recursive(dir, dir, &mut file_map, &mut visited, 0)?;
        } else {
            return Err(FastlaneError::L10nError {
                message: format!("localization path does not exist: {}", dir.display()),
            });
        }
    }

    for f in explicit_files {
        if !f.is_file() {
            return Err(FastlaneError::L10nError {
                message: format!("localization file does not exist: {}", f.display()),
            });
        }
        let rel = match root_dir {
            Some(base) => f
                .strip_prefix(base)
                .unwrap_or(f)
                .to_string_lossy()
                .replace('\\', "/"),
            None => f.to_string_lossy().replace('\\', "/"),
        };
        file_map.insert(rel, fs::read(f)?);
    }

    load_l10n_from_map(&file_map, default_locale)
}

fn collect_l10n_files_recursive(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
    visited: &mut usize,
    depth: usize,
) -> Result<(), FastlaneError> {
    if depth >= 16 || *visited >= 4096 {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(current)? {
        entries.push(entry?.path());
    }
    entries.sort();
    for path in entries {
        *visited += 1;
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if matches!(
                name,
                ".git" | "target" | "build" | "node_modules" | "DerivedData" | "Pods"
            ) {
                continue;
            }
            collect_l10n_files_recursive(root, &path, out, visited, depth + 1)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let is_l10n = name.ends_with(".xcstrings")
                || name.ends_with(".strings")
                || name.ends_with(".stringsdict")
                || (name == "strings.xml"
                    && path
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .is_some_and(|d| d == "values" || d.starts_with("values-")));
            if is_l10n {
                out.insert(rel, fs::read(&path)?);
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Localization Auditor & Store Metadata Character-Limit Validator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum L10nSeverity {
    Error,
    Warning,
    Note,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct L10nIssue {
    pub severity: L10nSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub source_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub message: String,
}

/// Per-locale coverage & issue summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocaleL10nSummary {
    pub locale: String,
    pub total_keys: usize,
    pub translated_keys: usize,
    pub missing_keys: usize,
    pub empty_keys: usize,
    pub format_mismatch_keys: usize,
    pub completeness_pct_x100: u32,
}

/// Configuration options for `audit_l10n_catalog`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct L10nAuditOptions {
    /// Override source/base locale (defaults to catalog `source_language` or `"en"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_locale: Option<String>,
    /// Required target locales that MUST be present and translated.
    #[serde(default)]
    pub required_locales: Vec<String>,
    /// Optional App Store (`deliver`) metadata to audit for 30/100/170/4000-char limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ios_metadata: Option<IosMetadata>,
    /// Optional Google Play (`supply`) metadata to audit for 30/80/500/4000-char limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_metadata: Option<AndroidMetadata>,
    /// Custom per-key maximum Unicode scalar character limits (e.g. `"app_store_title" -> 30`).
    #[serde(default)]
    pub max_length_rules: BTreeMap<String, usize>,
    /// Automatically enforce App Store / Play metadata limits on well-known metadata keys
    /// (`app_store_name`/`title` <= 30, `app_store_subtitle` <= 30, `app_store_keywords` <= 100,
    /// `app_store_promotional_text` <= 170, `play_short_description` <= 80,
    /// `app_store_description`/`play_full_description` <= 4000, `play_changelog` <= 500).
    #[serde(default = "default_true")]
    pub check_store_metadata_key_limits: bool,
    /// Treat warnings as failures.
    #[serde(default)]
    pub fail_on_warnings: bool,
}

impl Default for L10nAuditOptions {
    fn default() -> Self {
        Self {
            source_locale: None,
            required_locales: Vec::new(),
            ios_metadata: None,
            android_metadata: None,
            max_length_rules: BTreeMap::new(),
            check_store_metadata_key_limits: true,
            fail_on_warnings: false,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Complete deterministic report emitted by `audit_l10n_catalog`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct L10nAuditReport {
    pub passed: bool,
    pub source_locale: String,
    pub locales_checked: Vec<String>,
    pub source_key_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub note_count: usize,
    pub locale_summaries: Vec<LocaleL10nSummary>,
    pub errors: Vec<L10nIssue>,
    pub warnings: Vec<L10nIssue>,
    pub notes: Vec<L10nIssue>,
}

/// Built-in store metadata character limit lookup for canonical metadata localization keys.
pub fn builtin_store_metadata_limit(key: &str) -> Option<(usize, &'static str)> {
    match key.trim().to_ascii_lowercase().as_str() {
        "app_store_name" | "ios_app_name" | "store_app_name" => {
            Some((IOS_NAME_MAX_CHARS, "App Store name"))
        }
        "app_store_subtitle" | "ios_subtitle" | "store_subtitle" => {
            Some((IOS_SUBTITLE_MAX_CHARS, "App Store subtitle"))
        }
        "app_store_keywords" | "ios_keywords" | "store_keywords" => {
            Some((IOS_KEYWORDS_MAX_CHARS, "App Store keywords"))
        }
        "app_store_promotional_text" | "ios_promotional_text" => {
            Some((IOS_PROMOTIONAL_TEXT_MAX_CHARS, "App Store promotional text"))
        }
        "app_store_description" | "ios_description" => {
            Some((IOS_DESCRIPTION_MAX_CHARS, "App Store description"))
        }
        "app_store_release_notes" | "ios_release_notes" => {
            Some((IOS_RELEASE_NOTES_MAX_CHARS, "App Store release notes"))
        }
        "play_title" | "android_store_title" => {
            Some((ANDROID_TITLE_MAX_CHARS, "Google Play title"))
        }
        "play_short_description" | "android_short_description" => Some((
            ANDROID_SHORT_DESCRIPTION_MAX_CHARS,
            "Google Play short description",
        )),
        "play_full_description" | "android_full_description" => Some((
            ANDROID_FULL_DESCRIPTION_MAX_CHARS,
            "Google Play full description",
        )),
        "play_changelog" | "android_changelog" => {
            Some((ANDROID_CHANGELOG_MAX_CHARS, "Google Play changelog"))
        }
        _ => None,
    }
}

/// Audit a multi-locale `L10nCatalog` for missing keys, printf/format specifier crash bugs,
/// duplicate keys, empty translations, plural/array mismatches, and store metadata character limits.
pub fn audit_l10n_catalog(catalog: &L10nCatalog, opts: &L10nAuditOptions) -> L10nAuditReport {
    let mut issues: Vec<L10nIssue> = Vec::new();

    // Resolve source locale deterministically
    let source_locale = opts
        .source_locale
        .clone()
        .or_else(|| catalog.source_language.clone())
        .unwrap_or_else(|| {
            if catalog.locales.contains_key("en") {
                "en".to_string()
            } else if catalog.locales.contains_key("en-US") {
                "en-US".to_string()
            } else {
                catalog
                    .locales
                    .keys()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| "en".to_string())
            }
        });

    // 1. Promote parse diagnostics
    for diag in &catalog.parse_diagnostics {
        issues.push(L10nIssue {
            severity: diag.severity,
            code: diag.code.clone(),
            locale: diag.locale.clone(),
            key: diag.key.clone(),
            source_file: diag.source_file.clone(),
            line: diag.line,
            message: diag.message.clone(),
        });
    }

    // 2. Duplicate keys inside files
    for dup in &catalog.duplicates {
        let first_desc = dup
            .first_line
            .map(|l| format!(" (first defined at line {l})"))
            .unwrap_or_default();
        issues.push(L10nIssue {
            severity: L10nSeverity::Error,
            code: "L10N_DUPLICATE_KEY".to_string(),
            locale: Some(dup.locale.clone()),
            key: Some(dup.key.clone()),
            source_file: dup.source_file.clone(),
            line: dup.duplicate_line,
            message: format!(
                "{}: duplicate localization key '{}' in {}{first_desc}",
                dup.locale, dup.key, dup.source_file
            ),
        });
    }

    // 3. Stale keys in .xcstrings
    for stale in &catalog.stale_keys {
        let src_file = catalog
            .files_loaded
            .first()
            .cloned()
            .unwrap_or_else(|| "Localizable.xcstrings".to_string());
        issues.push(L10nIssue {
            severity: L10nSeverity::Warning,
            code: "L10N_STALE_KEY".to_string(),
            locale: None,
            key: Some(stale.clone()),
            source_file: src_file,
            line: None,
            message: format!("localization key '{stale}' is marked stale (extractionState=stale)"),
        });
    }

    let empty_map: BTreeMap<String, L10nEntry> = BTreeMap::new();
    let source_entries = catalog.locales.get(&source_locale).unwrap_or(&empty_map);

    // Collect all locales to check (present in catalog + explicitly required)
    let mut all_locales: BTreeSet<String> = catalog.locales.keys().cloned().collect();
    for req in &opts.required_locales {
        all_locales.insert(req.clone());
    }
    if all_locales.is_empty() {
        all_locales.insert(source_locale.clone());
    }

    // Check if required locales are completely absent
    for req in &opts.required_locales {
        if !catalog.locales.contains_key(req) && !source_entries.is_empty() {
            let src_file = catalog
                .files_loaded
                .first()
                .cloned()
                .unwrap_or_else(|| "l10n".to_string());
            issues.push(L10nIssue {
                severity: L10nSeverity::Error,
                code: "L10N_MISSING_LOCALE".to_string(),
                locale: Some(req.clone()),
                key: None,
                source_file: src_file,
                line: None,
                message: format!(
                    "required target locale '{req}' is completely missing from localization catalog"
                ),
            });
        }
    }

    // Precompute source format scans & signatures
    let mut source_scans: BTreeMap<String, FormatScanResult> = BTreeMap::new();
    for (key, src_entry) in source_entries {
        if src_entry.formatted {
            let scan = extract_format_specifiers(&src_entry.value, src_entry.platform);
            for bad in &scan.invalid_tokens {
                issues.push(L10nIssue {
                    severity: L10nSeverity::Error,
                    code: "L10N_INVALID_FORMAT_SPECIFIER".to_string(),
                    locale: Some(source_locale.clone()),
                    key: Some(key.clone()),
                    source_file: src_entry.source_file.clone(),
                    line: src_entry.line,
                    message: format!(
                        "{source_locale}: key '{key}' contains invalid/unescaped format specifier '{bad}'"
                    ),
                });
            }
            if scan.has_mixed_positional {
                issues.push(L10nIssue {
                    severity: L10nSeverity::Warning,
                    code: "L10N_MIXED_POSITIONAL_SPECIFIERS".to_string(),
                    locale: Some(source_locale.clone()),
                    key: Some(key.clone()),
                    source_file: src_entry.source_file.clone(),
                    line: src_entry.line,
                    message: format!(
                        "{source_locale}: key '{key}' mixes explicit positional (%1$...) and implicit format specifiers"
                    ),
                });
            }
            if scan.has_non_positional_multiple {
                issues.push(L10nIssue {
                    severity: L10nSeverity::Warning,
                    code: "L10N_NON_POSITIONAL_MULTI_SPECIFIER".to_string(),
                    locale: Some(source_locale.clone()),
                    key: Some(key.clone()),
                    source_file: src_entry.source_file.clone(),
                    line: src_entry.line,
                    message: format!(
                        "{source_locale}: Android key '{key}' uses multiple non-positional format specifiers; use %1$s/%2$d for safe reordering"
                    ),
                });
            }
            if let Err(conflict) = format_signature(&scan) {
                issues.push(L10nIssue {
                    severity: L10nSeverity::Error,
                    code: "L10N_FORMAT_SPECIFIER_MISMATCH".to_string(),
                    locale: Some(source_locale.clone()),
                    key: Some(key.clone()),
                    source_file: src_entry.source_file.clone(),
                    line: src_entry.line,
                    message: format!("{source_locale}: key '{key}' has {conflict}"),
                });
            }
            source_scans.insert(key.clone(), scan);
        }

        // Check char limits on source locale as well
        check_entry_char_limits(key, &source_locale, src_entry, opts, &mut issues);
    }

    // Count translatable source keys
    let translatable_source_keys: Vec<&String> = source_entries
        .iter()
        .filter(|(k, e)| e.translatable && !catalog.non_translatable_keys.contains(*k))
        .map(|(k, _)| k)
        .collect();

    let mut locale_summaries: Vec<LocaleL10nSummary> = Vec::new();

    for locale in &all_locales {
        let loc_entries = catalog.locales.get(locale).unwrap_or(&empty_map);
        if locale == &source_locale {
            let total = translatable_source_keys.len();
            locale_summaries.push(LocaleL10nSummary {
                locale: locale.clone(),
                total_keys: source_entries.len(),
                translated_keys: total,
                missing_keys: 0,
                empty_keys: 0,
                format_mismatch_keys: 0,
                completeness_pct_x100: 10_000,
            });
            continue;
        }

        let mut translated_keys = 0usize;
        let mut missing_keys = 0usize;
        let mut empty_keys = 0usize;
        let mut format_mismatch_keys = 0usize;

        for &key in &translatable_source_keys {
            let Some(src_entry) = source_entries.get(key) else {
                continue;
            };
            // For CLDR plurals, different languages legitimately have different plural forms
            // (e.g. Japanese only has `other`, Arabic has `zero`/`one`/`two`/`few`/`many`/`other`).
            // So do NOT require English `one` inside Japanese; only require `other` and check
            // every present plural item's format specifiers against the source `other` (or matching category)!
            let is_non_other_plural =
                src_entry.kind == L10nEntryKind::PluralItem && !key.ends_with(".other");

            let Some(target_entry) = loc_entries.get(key) else {
                if !is_non_other_plural {
                    missing_keys += 1;
                    issues.push(L10nIssue {
                        severity: L10nSeverity::Error,
                        code: "L10N_MISSING_KEY".to_string(),
                        locale: Some(locale.clone()),
                        key: Some(key.clone()),
                        source_file: src_entry.source_file.clone(),
                        line: src_entry.line,
                        message: format!(
                            "{locale}: missing translation for key '{key}' (present in source locale '{source_locale}')"
                        ),
                    });
                }
                continue;
            };

            // Untranslated / needs_review / new state check
            match target_entry.state {
                L10nTranslationState::New => {
                    issues.push(L10nIssue {
                        severity: L10nSeverity::Warning,
                        code: "L10N_UNTRANSLATED_STATE".to_string(),
                        locale: Some(locale.clone()),
                        key: Some(key.clone()),
                        source_file: target_entry.source_file.clone(),
                        line: target_entry.line,
                        message: format!(
                            "{locale}: key '{key}' is still in 'new' untranslated state"
                        ),
                    });
                }
                L10nTranslationState::NeedsReview => {
                    issues.push(L10nIssue {
                        severity: L10nSeverity::Warning,
                        code: "L10N_NEEDS_REVIEW".to_string(),
                        locale: Some(locale.clone()),
                        key: Some(key.clone()),
                        source_file: target_entry.source_file.clone(),
                        line: target_entry.line,
                        message: format!("{locale}: key '{key}' is flagged 'needs_review'"),
                    });
                }
                L10nTranslationState::Stale => {
                    issues.push(L10nIssue {
                        severity: L10nSeverity::Warning,
                        code: "L10N_STALE_KEY".to_string(),
                        locale: Some(locale.clone()),
                        key: Some(key.clone()),
                        source_file: target_entry.source_file.clone(),
                        line: target_entry.line,
                        message: format!("{locale}: key '{key}' is marked 'stale'"),
                    });
                }
                L10nTranslationState::Translated => {}
            }

            // Empty translation when source is non-empty
            if !src_entry.value.trim().is_empty() && target_entry.value.trim().is_empty() {
                empty_keys += 1;
                issues.push(L10nIssue {
                    severity: L10nSeverity::Error,
                    code: "L10N_EMPTY_TRANSLATION".to_string(),
                    locale: Some(locale.clone()),
                    key: Some(key.clone()),
                    source_file: target_entry.source_file.clone(),
                    line: target_entry.line,
                    message: format!(
                        "{locale}: translation for key '{key}' is empty (source '{source_locale}' is non-empty)"
                    ),
                });
            } else {
                translated_keys += 1;
            }

            // Format specifier crash check
            if src_entry.formatted && target_entry.formatted {
                let target_scan =
                    extract_format_specifiers(&target_entry.value, target_entry.platform);
                let mut had_fmt_err = false;
                for bad in &target_scan.invalid_tokens {
                    had_fmt_err = true;
                    issues.push(L10nIssue {
                        severity: L10nSeverity::Error,
                        code: "L10N_INVALID_FORMAT_SPECIFIER".to_string(),
                        locale: Some(locale.clone()),
                        key: Some(key.clone()),
                        source_file: target_entry.source_file.clone(),
                        line: target_entry.line,
                        message: format!(
                            "{locale}: key '{key}' contains invalid/unescaped format specifier '{bad}'"
                        ),
                    });
                }
                if target_scan.has_mixed_positional {
                    issues.push(L10nIssue {
                        severity: L10nSeverity::Warning,
                        code: "L10N_MIXED_POSITIONAL_SPECIFIERS".to_string(),
                        locale: Some(locale.clone()),
                        key: Some(key.clone()),
                        source_file: target_entry.source_file.clone(),
                        line: target_entry.line,
                        message: format!(
                            "{locale}: key '{key}' mixes explicit positional (%1$...) and implicit format specifiers"
                        ),
                    });
                }

                if let Some(src_scan) = source_scans.get(key) {
                    if compare_format_signatures(
                        locale,
                        &source_locale,
                        key,
                        target_entry,
                        src_scan,
                        &target_scan,
                        &mut issues,
                    ) {
                        had_fmt_err = true;
                    }
                }
                if had_fmt_err {
                    format_mismatch_keys += 1;
                }
            }

            // Character limits on target translation
            check_entry_char_limits(key, locale, target_entry, opts, &mut issues);
        }

        // Check target-only entries (orphan keys, OR valid locale-specific plural categories like Arabic `few`/`many` whose format specifiers must still match `.other`!)
        for (target_key, target_entry) in loc_entries {
            if source_entries.contains_key(target_key) {
                continue;
            }
            if target_entry.kind == L10nEntryKind::PluralItem {
                // Find matching `.other` key in source locale to validate format specifiers
                if let Some((prefix, _cat)) = target_key.rsplit_once('.') {
                    let other_key = format!("{prefix}.other");
                    if let Some(src_scan) = source_scans.get(&other_key) {
                        let target_scan =
                            extract_format_specifiers(&target_entry.value, target_entry.platform);
                        if compare_format_signatures(
                            locale,
                            &source_locale,
                            target_key,
                            target_entry,
                            src_scan,
                            &target_scan,
                            &mut issues,
                        ) {
                            format_mismatch_keys += 1;
                        }
                        continue;
                    }
                }
            }
            issues.push(L10nIssue {
                severity: L10nSeverity::Warning,
                code: "L10N_ORPHAN_KEY".to_string(),
                locale: Some(locale.clone()),
                key: Some(target_key.clone()),
                source_file: target_entry.source_file.clone(),
                line: target_entry.line,
                message: format!(
                    "{locale}: orphan key '{target_key}' does not exist in source locale '{source_locale}'"
                ),
            });
        }

        // Cross-check Android <string-array> lengths against source locale
        if let Some(src_arrays) = catalog.string_array_lengths.get(&source_locale) {
            let target_arrays = catalog.string_array_lengths.get(locale);
            for (arr_name, &src_len) in src_arrays {
                if let Some(&tgt_len) = target_arrays.and_then(|m| m.get(arr_name)) {
                    if tgt_len != src_len {
                        let src_file = loc_entries
                            .get(&format!("{arr_name}[0]"))
                            .map(|e| e.source_file.clone())
                            .unwrap_or_else(|| format!("values-{locale}/strings.xml"));
                        issues.push(L10nIssue {
                            severity: L10nSeverity::Error,
                            code: "L10N_STRING_ARRAY_LENGTH_MISMATCH".to_string(),
                            locale: Some(locale.clone()),
                            key: Some(arr_name.clone()),
                            source_file: src_file,
                            line: None,
                            message: format!(
                                "{locale}: <string-array name=\"{arr_name}\"> has {tgt_len} items, expected {src_len} to match source locale '{source_locale}'"
                            ),
                        });
                    }
                }
            }
        }

        let required_count = translatable_source_keys
            .iter()
            .filter(|k| {
                source_entries
                    .get(**k)
                    .map(|e| !(e.kind == L10nEntryKind::PluralItem && !k.ends_with(".other")))
                    .unwrap_or(true)
            })
            .count();
        let pct_x100 = if required_count == 0 {
            10_000
        } else {
            let covered = required_count.saturating_sub(missing_keys + empty_keys);
            ((covered as u64 * 10_000) / required_count as u64) as u32
        };

        locale_summaries.push(LocaleL10nSummary {
            locale: locale.clone(),
            total_keys: loc_entries.len(),
            translated_keys,
            missing_keys,
            empty_keys,
            format_mismatch_keys,
            completeness_pct_x100: pct_x100,
        });
    }

    // 4. App Store & Google Play Store Metadata Character Limits (30 / 80 / 100 / 170 / 500 / 4000)
    if let Some(ref ios_meta) = opts.ios_metadata {
        let rep = validate_ios_metadata(ios_meta);
        for iss in rep.errors.into_iter().chain(rep.warnings) {
            let uri = match iss.locale.as_deref() {
                Some(loc) => format!("fastlane/metadata/{loc}/{}", iss.field),
                None => format!("fastlane/metadata/{}", iss.field),
            };
            issues.push(L10nIssue {
                severity: match iss.severity {
                    MetadataSeverity::Error => L10nSeverity::Error,
                    MetadataSeverity::Warning => L10nSeverity::Warning,
                },
                code: if iss.limit.is_some() {
                    "L10N_METADATA_CHAR_LIMIT_EXCEEDED".to_string()
                } else {
                    "L10N_METADATA_INVALID".to_string()
                },
                locale: iss.locale,
                key: Some(iss.field),
                source_file: uri,
                line: None,
                message: iss.message,
            });
        }
    }
    if let Some(ref android_meta) = opts.android_metadata {
        let rep = validate_android_metadata(android_meta);
        for iss in rep.errors.into_iter().chain(rep.warnings) {
            let uri = match iss.locale.as_deref() {
                Some(loc) => format!("fastlane/metadata/android/{loc}/{}", iss.field),
                None => format!("fastlane/metadata/android/{}", iss.field),
            };
            issues.push(L10nIssue {
                severity: match iss.severity {
                    MetadataSeverity::Error => L10nSeverity::Error,
                    MetadataSeverity::Warning => L10nSeverity::Warning,
                },
                code: if iss.limit.is_some() {
                    "L10N_METADATA_CHAR_LIMIT_EXCEEDED".to_string()
                } else {
                    "L10N_METADATA_INVALID".to_string()
                },
                locale: iss.locale,
                key: Some(iss.field),
                source_file: uri,
                line: None,
                message: iss.message,
            });
        }
    }

    // Deterministic sorting
    issues.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.locale.cmp(&b.locale))
            .then_with(|| a.key.cmp(&b.key))
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.message.cmp(&b.message))
    });

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    for iss in issues {
        match iss.severity {
            L10nSeverity::Error => errors.push(iss),
            L10nSeverity::Warning => warnings.push(iss),
            L10nSeverity::Note => notes.push(iss),
        }
    }

    let error_count = errors.len();
    let warning_count = warnings.len();
    let note_count = notes.len();
    let passed = error_count == 0 && (!opts.fail_on_warnings || warning_count == 0);

    L10nAuditReport {
        passed,
        source_locale,
        locales_checked: all_locales.into_iter().collect(),
        source_key_count: source_entries.len(),
        error_count,
        warning_count,
        note_count,
        locale_summaries,
        errors,
        warnings,
        notes,
    }
}

fn compare_format_signatures(
    locale: &str,
    source_locale: &str,
    key: &str,
    target_entry: &L10nEntry,
    src_scan: &FormatScanResult,
    target_scan: &FormatScanResult,
    issues: &mut Vec<L10nIssue>,
) -> bool {
    let src_sig = match format_signature(src_scan) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let tgt_sig = match format_signature(target_scan) {
        Ok(s) => s,
        Err(conflict) => {
            issues.push(L10nIssue {
                severity: L10nSeverity::Error,
                code: "L10N_FORMAT_SPECIFIER_MISMATCH".to_string(),
                locale: Some(locale.to_string()),
                key: Some(key.to_string()),
                source_file: target_entry.source_file.clone(),
                line: target_entry.line,
                message: format!("{locale}: key '{key}' has {conflict}"),
            });
            return true;
        }
    };

    if src_sig == tgt_sig {
        // Also verify Apple %#@varName@ variable names match when present
        let src_vars: BTreeSet<&str> = src_scan
            .specifiers
            .iter()
            .filter_map(|s| s.localized_var_name.as_deref())
            .collect();
        let tgt_vars: BTreeSet<&str> = target_scan
            .specifiers
            .iter()
            .filter_map(|s| s.localized_var_name.as_deref())
            .collect();
        if src_vars != tgt_vars {
            issues.push(L10nIssue {
                severity: L10nSeverity::Error,
                code: "L10N_FORMAT_SPECIFIER_MISMATCH".to_string(),
                locale: Some(locale.to_string()),
                key: Some(key.to_string()),
                source_file: target_entry.source_file.clone(),
                line: target_entry.line,
                message: format!(
                    "{locale}: key '{key}' localized variable placeholders {tgt_vars:?} do not match source '{source_locale}' {src_vars:?}"
                ),
            });
            return true;
        }
        return false;
    }

    let mut had_err = false;
    // Check type mismatches at shared positions
    for (&pos, &src_ty) in &src_sig {
        match tgt_sig.get(&pos) {
            Some(&tgt_ty) if tgt_ty != src_ty => {
                had_err = true;
                issues.push(L10nIssue {
                    severity: L10nSeverity::Error,
                    code: "L10N_FORMAT_SPECIFIER_MISMATCH".to_string(),
                    locale: Some(locale.to_string()),
                    key: Some(key.to_string()),
                    source_file: target_entry.source_file.clone(),
                    line: target_entry.line,
                    message: format!(
                        "{locale}: format crash risk on key '{key}' at argument #{pos}: target has {} but source '{source_locale}' expects {}",
                        tgt_ty.as_str(),
                        src_ty.as_str()
                    ),
                });
            }
            None => {
                // In plural forms (e.g. `one` = "One item" vs `other` = "%d items"), omitting %d in `one` is valid,
                // EXCEPT on `other` or non-plural strings where dropping an argument can indicate a broken translation!
                let allow_omitted_in_plural = target_entry.kind == L10nEntryKind::PluralItem
                    && !key.ends_with(".other")
                    && tgt_sig.is_empty();
                if !allow_omitted_in_plural {
                    had_err = true;
                    issues.push(L10nIssue {
                        severity: L10nSeverity::Error,
                        code: "L10N_FORMAT_SPECIFIER_COUNT_MISMATCH".to_string(),
                        locale: Some(locale.to_string()),
                        key: Some(key.to_string()),
                        source_file: target_entry.source_file.clone(),
                        line: target_entry.line,
                        message: format!(
                            "{locale}: key '{key}' is missing format argument #{pos} ({}) required by source '{source_locale}'",
                            src_ty.as_str()
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    // Extra positional argument in target not present in source -> guaranteed runtime crash!
    for (&pos, &tgt_ty) in &tgt_sig {
        if !src_sig.contains_key(&pos) {
            had_err = true;
            issues.push(L10nIssue {
                severity: L10nSeverity::Error,
                code: "L10N_FORMAT_SPECIFIER_COUNT_MISMATCH".to_string(),
                locale: Some(locale.to_string()),
                key: Some(key.to_string()),
                source_file: target_entry.source_file.clone(),
                line: target_entry.line,
                message: format!(
                    "{locale}: format crash risk on key '{key}': unexpected extra argument #{pos} ({}) not present in source '{source_locale}'",
                    tgt_ty.as_str()
                ),
            });
        }
    }

    had_err
}

fn check_entry_char_limits(
    key: &str,
    locale: &str,
    entry: &L10nEntry,
    opts: &L10nAuditOptions,
    issues: &mut Vec<L10nIssue>,
) {
    let char_len = entry.value.chars().count();
    if let Some(&limit) = opts.max_length_rules.get(key) {
        if char_len > limit {
            issues.push(L10nIssue {
                severity: L10nSeverity::Error,
                code: "L10N_METADATA_CHAR_LIMIT_EXCEEDED".to_string(),
                locale: Some(locale.to_string()),
                key: Some(key.to_string()),
                source_file: entry.source_file.clone(),
                line: entry.line,
                message: format!(
                    "{locale}: key '{key}' length {char_len} exceeds configured limit of {limit} characters"
                ),
            });
        }
        return;
    }
    if opts.check_store_metadata_key_limits {
        if let Some((limit, label)) = builtin_store_metadata_limit(key) {
            if char_len > limit {
                issues.push(L10nIssue {
                    severity: L10nSeverity::Error,
                    code: "L10N_METADATA_CHAR_LIMIT_EXCEEDED".to_string(),
                    locale: Some(locale.to_string()),
                    key: Some(key.to_string()),
                    source_file: entry.source_file.clone(),
                    line: entry.line,
                    message: format!(
                        "{locale}: key '{key}' ({label}) length {char_len} exceeds store limit of {limit} characters"
                    ),
                });
            }
        }
    }
}

/// Convenience helper: audit localization files from disk (plus optional iOS/Android metadata dirs).
pub fn audit_l10n_from_paths(
    root_dir: Option<&Path>,
    explicit_files: &[PathBuf],
    ios_metadata_dir: Option<&Path>,
    android_metadata_dir: Option<&Path>,
    mut opts: L10nAuditOptions,
) -> Result<(L10nCatalog, L10nAuditReport), FastlaneError> {
    let default_loc = opts.source_locale.as_deref().unwrap_or("en");
    let catalog = load_l10n_from_paths(root_dir, explicit_files, default_loc)?;
    if let Some(dir) = ios_metadata_dir {
        opts.ios_metadata = Some(load_ios_metadata(dir)?);
    }
    if let Some(dir) = android_metadata_dir {
        opts.android_metadata = Some(load_android_metadata(dir)?);
    }
    let report = audit_l10n_catalog(&catalog, &opts);
    Ok((catalog, report))
}

// ---------------------------------------------------------------------------
// 8. OASIS SARIF 2.1.0 Projection for L10n Findings
// ---------------------------------------------------------------------------

/// Convert `L10nAuditReport` findings into normalized `UnifiedAuditFinding`s.
pub fn l10n_report_to_unified_findings(report: &L10nAuditReport) -> Vec<UnifiedAuditFinding> {
    report
        .errors
        .iter()
        .chain(report.warnings.iter())
        .chain(report.notes.iter())
        .map(|iss| UnifiedAuditFinding {
            domain: "l10n".to_string(),
            rule_id: iss.code.clone(),
            level: match iss.severity {
                L10nSeverity::Error => SarifLevel::Error,
                L10nSeverity::Warning => SarifLevel::Warning,
                L10nSeverity::Note => SarifLevel::Note,
            },
            uri: iss.source_file.clone(),
            line: iss.line,
            itms_code: None,
            message: iss.message.clone(),
        })
        .collect()
}

/// Emit a valid OASIS SARIF 2.1.0 log directly from a `L10nAuditReport`.
pub fn l10n_report_to_sarif(
    report: &L10nAuditReport,
    redactor: Option<&SecretRedactor>,
) -> SarifLog {
    let findings = l10n_report_to_unified_findings(report);
    let domains = vec!["l10n".to_string()];
    build_sarif_2_1_0(&domains, &findings, report.passed, redactor)
}

// ---------------------------------------------------------------------------
// 9. OASIS XLIFF 1.2 XML Exporter, Round-Trip Parser & Validator
// ---------------------------------------------------------------------------

/// Options controlling OASIS XLIFF 1.2 bundle generation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XliffExportOptions {
    /// Override source language (defaults to catalog `source_language` or `"en"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_language: Option<String>,
    /// Target language for exported `<file target-language="...">`.
    pub target_language: String,
    /// When true, export only entries missing or untranslated/empty in `target_language`.
    #[serde(default)]
    pub untranslated_only: bool,
    /// Include non-translatable keys (default `false` — translators should not see `shouldTranslate: false`).
    #[serde(default)]
    pub include_non_translatable: bool,
    /// Tool version stamped into `<tool tool-version="...">`.
    #[serde(default = "default_xliff_tool_version")]
    pub tool_version: String,
}

fn default_xliff_tool_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Summary returned alongside exported XLIFF 1.2 XML.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XliffExportResult {
    pub source_language: String,
    pub target_language: String,
    pub file_count: usize,
    pub trans_unit_count: usize,
    pub translated_count: usize,
    pub needs_translation_count: usize,
    pub xml: String,
}

/// Parsed XLIFF 1.2 translation unit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XliffTransUnit {
    pub id: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Parsed XLIFF 1.2 `<file>` section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XliffFile {
    pub original: String,
    pub source_language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_language: Option<String>,
    pub datatype: String,
    pub trans_units: Vec<XliffTransUnit>,
}

/// Parsed OASIS XLIFF 1.2 document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XliffDocument {
    pub version: String,
    pub xmlns: Option<String>,
    pub files: Vec<XliffFile>,
}

/// Validation report produced by `validate_xliff_1_2`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XliffValidationReport {
    pub valid: bool,
    pub file_count: usize,
    pub trans_unit_count: usize,
    pub errors: Vec<String>,
}

/// Export a multi-locale `L10nCatalog` to a deterministic, schema-valid **OASIS XLIFF 1.2** XML bundle.
pub fn export_xliff_1_2(
    catalog: &L10nCatalog,
    opts: &XliffExportOptions,
) -> Result<XliffExportResult, FastlaneError> {
    let target_lang = opts.target_language.trim();
    if target_lang.is_empty() {
        return Err(FastlaneError::L10nError {
            message: "XLIFF 1.2 export requires a non-empty target_language".to_string(),
        });
    }
    let source_lang = opts
        .source_language
        .clone()
        .or_else(|| catalog.source_language.clone())
        .unwrap_or_else(|| "en".to_string());

    let empty_map: BTreeMap<String, L10nEntry> = BTreeMap::new();
    let source_entries = catalog.locales.get(&source_lang).unwrap_or(&empty_map);
    let target_entries = catalog.locales.get(target_lang).unwrap_or(&empty_map);

    // Group entries deterministically by original source_file -> sorted keys
    let mut by_file: BTreeMap<String, Vec<&L10nEntry>> = BTreeMap::new();
    for (key, src_entry) in source_entries {
        if !opts.include_non_translatable
            && (!src_entry.translatable || catalog.non_translatable_keys.contains(key))
        {
            continue;
        }
        let target_opt = target_entries.get(key);
        let is_translated = target_opt.is_some_and(|t| {
            !t.value.trim().is_empty() && t.state == L10nTranslationState::Translated
        });
        if opts.untranslated_only && is_translated {
            continue;
        }
        by_file
            .entry(src_entry.source_file.clone())
            .or_default()
            .push(src_entry);
    }

    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<xliff xmlns=\"{XLIFF_1_2_NAMESPACE}\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" version=\"1.2\" xsi:schemaLocation=\"{XLIFF_1_2_NAMESPACE} http://docs.oasis-open.org/xliff/v1.2/os/xliff-core-1.2-strict.xsd\">\n"
    ));

    let mut total_units = 0usize;
    let mut translated_count = 0usize;
    let mut needs_translation_count = 0usize;

    for (orig_file, mut entries) in by_file.clone() {
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        xml.push_str(&format!(
            "  <file original=\"{}\" source-language=\"{}\" target-language=\"{}\" datatype=\"plaintext\">\n",
            escape_xml_attr(&orig_file),
            escape_xml_attr(&source_lang),
            escape_xml_attr(target_lang),
        ));
        xml.push_str("    <header>\n");
        xml.push_str(&format!(
            "      <tool tool-id=\"fastlane-rs\" tool-name=\"fastlane-rs\" tool-version=\"{}\"/>\n",
            escape_xml_attr(&opts.tool_version),
        ));
        xml.push_str("    </header>\n");
        xml.push_str("    <body>\n");

        for src_entry in entries {
            total_units += 1;
            let tgt_opt = target_entries.get(&src_entry.key);
            xml.push_str(&format!(
                "      <trans-unit id=\"{}\" xml:space=\"preserve\">\n",
                escape_xml_attr(&src_entry.key),
            ));
            xml.push_str(&format!(
                "        <source>{}</source>\n",
                escape_xml_text(&src_entry.value),
            ));
            match tgt_opt {
                Some(tgt) if !tgt.value.trim().is_empty() => {
                    let state = tgt.state.as_xliff_state();
                    if tgt.state == L10nTranslationState::Translated {
                        translated_count += 1;
                    } else {
                        needs_translation_count += 1;
                    }
                    xml.push_str(&format!(
                        "        <target state=\"{state}\">{}</target>\n",
                        escape_xml_text(&tgt.value),
                    ));
                }
                _ => {
                    needs_translation_count += 1;
                    xml.push_str("        <target state=\"needs-translation\"></target>\n");
                }
            }
            let note_opt = src_entry
                .comment
                .as_deref()
                .or_else(|| catalog.comments.get(&src_entry.key).map(String::as_str));
            if let Some(note) = note_opt {
                if !note.trim().is_empty() {
                    xml.push_str(&format!("        <note>{}</note>\n", escape_xml_text(note)));
                }
            }
            xml.push_str("      </trans-unit>\n");
        }

        xml.push_str("    </body>\n");
        xml.push_str("  </file>\n");
    }

    xml.push_str("</xliff>\n");

    Ok(XliffExportResult {
        source_language: source_lang,
        target_language: target_lang.to_string(),
        file_count: by_file.len(),
        trans_unit_count: total_units,
        translated_count,
        needs_translation_count,
        xml,
    })
}

/// Parse an OASIS XLIFF 1.2 XML document back into structured `XliffDocument` data.
pub fn parse_xliff_1_2(xml: &str) -> Result<XliffDocument, FastlaneError> {
    let root = parse_xml_document(xml, "export.xliff")?;
    if root.tag != "xliff" {
        return Err(FastlaneError::L10nError {
            message: format!("expected root <xliff> element, got <{}>", root.tag),
        });
    }
    let version = root.attrs.get("version").cloned().unwrap_or_default();
    let xmlns = root.attrs.get("xmlns").cloned();

    let mut files = Vec::new();
    for file_el in root.child_elements() {
        if file_el.tag != "file" {
            continue;
        }
        let original = file_el.attrs.get("original").cloned().unwrap_or_default();
        let source_language = file_el
            .attrs
            .get("source-language")
            .cloned()
            .unwrap_or_default();
        let target_language = file_el.attrs.get("target-language").cloned();
        let datatype = file_el
            .attrs
            .get("datatype")
            .cloned()
            .unwrap_or_else(|| "plaintext".to_string());

        let mut trans_units = Vec::new();
        for sec in file_el.child_elements() {
            if sec.tag == "body" {
                collect_xliff_trans_units(sec, &mut trans_units, 0);
            }
        }

        files.push(XliffFile {
            original,
            source_language,
            target_language,
            datatype,
            trans_units,
        });
    }

    Ok(XliffDocument {
        version,
        xmlns,
        files,
    })
}

fn collect_xliff_trans_units(parent: &XmlElement, out: &mut Vec<XliffTransUnit>, depth: usize) {
    if depth >= 16 {
        return;
    }
    for el in parent.child_elements() {
        if el.tag == "trans-unit" {
            let id = el.attrs.get("id").cloned().unwrap_or_default();
            let mut source = String::new();
            let mut target = None;
            let mut target_state = None;
            let mut note = None;
            for child in el.child_elements() {
                match child.tag.as_str() {
                    "source" => source = child.text_content(),
                    "target" => {
                        target = Some(child.text_content());
                        target_state = child.attrs.get("state").cloned();
                    }
                    "note" => note = Some(child.text_content()),
                    _ => {}
                }
            }
            out.push(XliffTransUnit {
                id,
                source,
                target,
                target_state,
                note,
            });
        } else if el.tag == "group" {
            collect_xliff_trans_units(el, out, depth + 1);
        }
    }
}

/// Strictly validate an OASIS XLIFF 1.2 XML string for required version, namespace, `<file>`,
/// unique `<trans-unit id="...">`, and `<source>` elements.
pub fn validate_xliff_1_2(xml: &str) -> XliffValidationReport {
    let doc = match parse_xliff_1_2(xml) {
        Ok(d) => d,
        Err(e) => {
            return XliffValidationReport {
                valid: false,
                file_count: 0,
                trans_unit_count: 0,
                errors: vec![e.to_string()],
            };
        }
    };

    let mut errors = Vec::new();
    let mut trans_unit_count = 0usize;

    if doc.version != "1.2" {
        errors.push(format!(
            "XLIFF version must be '1.2', got '{}'",
            doc.version
        ));
    }
    if doc.xmlns.as_deref() != Some(XLIFF_1_2_NAMESPACE) {
        errors.push(format!(
            "XLIFF xmlns must be '{XLIFF_1_2_NAMESPACE}', got {:?}",
            doc.xmlns
        ));
    }

    for (f_idx, f) in doc.files.iter().enumerate() {
        if f.original.trim().is_empty() {
            errors.push(format!(
                "file[{f_idx}] missing required 'original' attribute"
            ));
        }
        if f.source_language.trim().is_empty() {
            errors.push(format!(
                "file[{f_idx}] ('{}') missing required 'source-language' attribute",
                f.original
            ));
        }
        let mut seen_ids = BTreeSet::new();
        for (u_idx, u) in f.trans_units.iter().enumerate() {
            trans_unit_count += 1;
            if u.id.trim().is_empty() {
                errors.push(format!(
                    "file[{f_idx}].trans-unit[{u_idx}] missing required 'id' attribute"
                ));
            } else if !seen_ids.insert(u.id.clone()) {
                errors.push(format!(
                    "file[{f_idx}] ('{}') contains duplicate trans-unit id '{}'",
                    f.original, u.id
                ));
            }
        }
    }

    XliffValidationReport {
        valid: errors.is_empty(),
        file_count: doc.files.len(),
        trans_unit_count,
        errors,
    }
}

use crate::error::FastlaneError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

// Apple App Store Connect (`deliver`) exact character limits
pub const IOS_NAME_MAX_CHARS: usize = 30;
pub const IOS_SUBTITLE_MAX_CHARS: usize = 30;
pub const IOS_KEYWORDS_MAX_CHARS: usize = 100;
pub const IOS_PROMOTIONAL_TEXT_MAX_CHARS: usize = 170;
pub const IOS_DESCRIPTION_MAX_CHARS: usize = 4000;
pub const IOS_RELEASE_NOTES_MAX_CHARS: usize = 4000;

// Google Play Console (`supply`) exact character limits
pub const ANDROID_TITLE_MAX_CHARS: usize = 30;
pub const ANDROID_SHORT_DESCRIPTION_MAX_CHARS: usize = 80;
pub const ANDROID_FULL_DESCRIPTION_MAX_CHARS: usize = 4000;
pub const ANDROID_CHANGELOG_MAX_CHARS: usize = 500;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MetadataSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetadataIssue {
    pub severity: MetadataSeverity,
    pub locale: Option<String>,
    pub field: String,
    pub length: usize,
    pub limit: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetadataValidationReport {
    pub platform: String,
    pub valid: bool,
    pub locale_count: usize,
    pub errors: Vec<MetadataIssue>,
    pub warnings: Vec<MetadataIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IosLocaleMetadata {
    pub name: Option<String>,
    pub subtitle: Option<String>,
    pub description: Option<String>,
    pub release_notes: Option<String>,
    pub keywords: Option<String>,
    pub promotional_text: Option<String>,
    pub support_url: Option<String>,
    pub marketing_url: Option<String>,
    pub privacy_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IosMetadata {
    pub copyright: Option<String>,
    pub primary_category: Option<String>,
    pub secondary_category: Option<String>,
    pub locales: BTreeMap<String, IosLocaleMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AndroidLocaleMetadata {
    pub title: Option<String>,
    pub short_description: Option<String>,
    pub full_description: Option<String>,
    pub video: Option<String>,
    pub default_changelog: Option<String>,
    pub changelogs: BTreeMap<u64, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AndroidMetadata {
    pub locales: BTreeMap<String, AndroidLocaleMetadata>,
}

fn trim_metadata_text(raw: &str) -> String {
    raw.trim_end_matches(['\r', '\n']).to_string()
}

/// Parse iOS `deliver` metadata from an in-memory map of relative paths (e.g. `"en-US/name.txt"` -> content).
pub fn parse_ios_metadata_map(files: &BTreeMap<String, String>) -> IosMetadata {
    let mut meta = IosMetadata::default();
    for (rel_path, raw_content) in files {
        let normalized = rel_path.trim_start_matches("./").replace('\\', "/");
        let content = trim_metadata_text(raw_content);
        match normalized.as_str() {
            "copyright.txt" => meta.copyright = Some(content),
            "primary_category.txt" => meta.primary_category = Some(content),
            "secondary_category.txt" => meta.secondary_category = Some(content),
            other => {
                if let Some((locale, file)) = other.split_once('/') {
                    if locale == "review_information" || locale == "android" || file.contains('/') {
                        continue;
                    }
                    let entry = meta.locales.entry(locale.to_string()).or_default();
                    match file {
                        "name.txt" => entry.name = Some(content),
                        "subtitle.txt" => entry.subtitle = Some(content),
                        "description.txt" => entry.description = Some(content),
                        "release_notes.txt" => entry.release_notes = Some(content),
                        "keywords.txt" => entry.keywords = Some(content),
                        "promotional_text.txt" => entry.promotional_text = Some(content),
                        "support_url.txt" => entry.support_url = Some(content),
                        "marketing_url.txt" => entry.marketing_url = Some(content),
                        "privacy_url.txt" => entry.privacy_url = Some(content),
                        _ => {}
                    }
                }
            }
        }
    }
    meta
}

/// Load iOS `deliver` metadata directory (`fastlane/metadata/`) from disk.
pub fn load_ios_metadata(root: &Path) -> Result<IosMetadata, FastlaneError> {
    if !root.is_dir() {
        return Err(FastlaneError::MetadataError {
            message: format!("iOS metadata directory does not exist: {}", root.display()),
        });
    }
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        if path.is_file() && name.ends_with(".txt") {
            files.insert(name, fs::read_to_string(&path)?);
        } else if path.is_dir() && name != "android" && name != "review_information" {
            for sub in fs::read_dir(&path)? {
                let sub = sub?;
                let sub_path = sub.path();
                if sub_path.is_file() {
                    if let Some(sub_name) = sub.file_name().to_str() {
                        if sub_name.ends_with(".txt") {
                            files.insert(
                                format!("{name}/{sub_name}"),
                                fs::read_to_string(&sub_path)?,
                            );
                        }
                    }
                }
            }
        }
    }
    Ok(parse_ios_metadata_map(&files))
}

/// Validate iOS `deliver` metadata against Apple App Store Connect character & URL constraints.
pub fn validate_ios_metadata(meta: &IosMetadata) -> MetadataValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if meta.locales.is_empty() {
        warnings.push(MetadataIssue {
            severity: MetadataSeverity::Warning,
            locale: None,
            field: "locales".to_string(),
            length: 0,
            limit: None,
            message: "no iOS metadata locale directories found".to_string(),
        });
    }

    for (locale, data) in &meta.locales {
        check_max_len(
            &mut errors,
            locale,
            "name.txt",
            data.name.as_deref(),
            IOS_NAME_MAX_CHARS,
        );
        check_max_len(
            &mut errors,
            locale,
            "subtitle.txt",
            data.subtitle.as_deref(),
            IOS_SUBTITLE_MAX_CHARS,
        );
        check_max_len(
            &mut errors,
            locale,
            "keywords.txt",
            data.keywords.as_deref(),
            IOS_KEYWORDS_MAX_CHARS,
        );
        check_max_len(
            &mut errors,
            locale,
            "promotional_text.txt",
            data.promotional_text.as_deref(),
            IOS_PROMOTIONAL_TEXT_MAX_CHARS,
        );
        check_max_len(
            &mut errors,
            locale,
            "description.txt",
            data.description.as_deref(),
            IOS_DESCRIPTION_MAX_CHARS,
        );
        check_max_len(
            &mut errors,
            locale,
            "release_notes.txt",
            data.release_notes.as_deref(),
            IOS_RELEASE_NOTES_MAX_CHARS,
        );

        for (field, val) in [
            ("support_url.txt", data.support_url.as_deref()),
            ("marketing_url.txt", data.marketing_url.as_deref()),
            ("privacy_url.txt", data.privacy_url.as_deref()),
        ] {
            if let Some(url) = val {
                let trimmed = url.trim();
                if !trimmed.is_empty()
                    && !trimmed.starts_with("https://")
                    && !trimmed.starts_with("http://")
                {
                    errors.push(MetadataIssue {
                        severity: MetadataSeverity::Error,
                        locale: Some(locale.clone()),
                        field: field.to_string(),
                        length: trimmed.chars().count(),
                        limit: None,
                        message: format!(
                            "{locale}/{field}: URL must start with http:// or https://"
                        ),
                    });
                }
            }
        }

        if let Some(ref kw) = data.keywords {
            if kw.contains(", ") {
                warnings.push(MetadataIssue {
                    severity: MetadataSeverity::Warning,
                    locale: Some(locale.clone()),
                    field: "keywords.txt".to_string(),
                    length: kw.chars().count(),
                    limit: Some(IOS_KEYWORDS_MAX_CHARS),
                    message: format!(
                        "{locale}/keywords.txt: spaces after commas waste characters toward the {IOS_KEYWORDS_MAX_CHARS}-char Apple limit"
                    ),
                });
            }
        }
    }

    MetadataValidationReport {
        platform: "ios".to_string(),
        valid: errors.is_empty(),
        locale_count: meta.locales.len(),
        errors,
        warnings,
    }
}

/// Parse Android `supply` metadata from an in-memory map of relative paths
/// (e.g. `"en-US/title.txt"`, `"en-US/changelogs/42.txt"`).
pub fn parse_android_metadata_map(files: &BTreeMap<String, String>) -> AndroidMetadata {
    let mut meta = AndroidMetadata::default();
    for (rel_path, raw_content) in files {
        let normalized = rel_path.trim_start_matches("./").replace('\\', "/");
        let stripped = normalized.strip_prefix("android/").unwrap_or(&normalized);
        let content = trim_metadata_text(raw_content);
        let Some((locale, rest)) = stripped.split_once('/') else {
            continue;
        };
        let entry = meta.locales.entry(locale.to_string()).or_default();
        if let Some(cl_file) = rest.strip_prefix("changelogs/") {
            if cl_file == "default.txt" {
                entry.default_changelog = Some(content);
            } else if let Some(stem) = cl_file.strip_suffix(".txt") {
                if let Ok(code) = stem.parse::<u64>() {
                    entry.changelogs.insert(code, content);
                }
            }
        } else {
            match rest {
                "title.txt" => entry.title = Some(content),
                "short_description.txt" => entry.short_description = Some(content),
                "full_description.txt" => entry.full_description = Some(content),
                "video.txt" => entry.video = Some(content),
                _ => {}
            }
        }
    }
    meta
}

/// Load Android `supply` metadata directory (`fastlane/metadata/android/`) from disk.
pub fn load_android_metadata(root: &Path) -> Result<AndroidMetadata, FastlaneError> {
    if !root.is_dir() {
        return Err(FastlaneError::MetadataError {
            message: format!(
                "Android metadata directory does not exist: {}",
                root.display()
            ),
        });
    }
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let locale_path = entry.path();
        if !locale_path.is_dir() {
            continue;
        }
        let Some(locale) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        for sub in fs::read_dir(&locale_path)? {
            let sub = sub?;
            let sub_path = sub.path();
            let Some(sub_name) = sub.file_name().to_str().map(String::from) else {
                continue;
            };
            if sub_path.is_file() && sub_name.ends_with(".txt") {
                files.insert(
                    format!("{locale}/{sub_name}"),
                    fs::read_to_string(&sub_path)?,
                );
            } else if sub_path.is_dir() && sub_name == "changelogs" {
                for cl in fs::read_dir(&sub_path)? {
                    let cl = cl?;
                    let cl_path = cl.path();
                    if cl_path.is_file() {
                        if let Some(cl_name) = cl.file_name().to_str() {
                            if cl_name.ends_with(".txt") {
                                files.insert(
                                    format!("{locale}/changelogs/{cl_name}"),
                                    fs::read_to_string(&cl_path)?,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(parse_android_metadata_map(&files))
}

/// Validate Android `supply` metadata against Google Play Console character limits.
pub fn validate_android_metadata(meta: &AndroidMetadata) -> MetadataValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if meta.locales.is_empty() {
        warnings.push(MetadataIssue {
            severity: MetadataSeverity::Warning,
            locale: None,
            field: "locales".to_string(),
            length: 0,
            limit: None,
            message: "no Android metadata locale directories found".to_string(),
        });
    }

    for (locale, data) in &meta.locales {
        check_max_len(
            &mut errors,
            locale,
            "title.txt",
            data.title.as_deref(),
            ANDROID_TITLE_MAX_CHARS,
        );
        check_max_len(
            &mut errors,
            locale,
            "short_description.txt",
            data.short_description.as_deref(),
            ANDROID_SHORT_DESCRIPTION_MAX_CHARS,
        );
        check_max_len(
            &mut errors,
            locale,
            "full_description.txt",
            data.full_description.as_deref(),
            ANDROID_FULL_DESCRIPTION_MAX_CHARS,
        );
        check_max_len(
            &mut errors,
            locale,
            "changelogs/default.txt",
            data.default_changelog.as_deref(),
            ANDROID_CHANGELOG_MAX_CHARS,
        );
        for (version_code, text) in &data.changelogs {
            let field = format!("changelogs/{version_code}.txt");
            check_max_len(
                &mut errors,
                locale,
                &field,
                Some(text.as_str()),
                ANDROID_CHANGELOG_MAX_CHARS,
            );
        }
    }

    MetadataValidationReport {
        platform: "android".to_string(),
        valid: errors.is_empty(),
        locale_count: meta.locales.len(),
        errors,
        warnings,
    }
}

fn check_max_len(
    errors: &mut Vec<MetadataIssue>,
    locale: &str,
    field: &str,
    value: Option<&str>,
    limit: usize,
) {
    if let Some(text) = value {
        let len = text.chars().count();
        if len > limit {
            errors.push(MetadataIssue {
                severity: MetadataSeverity::Error,
                locale: Some(locale.to_string()),
                field: field.to_string(),
                length: len,
                limit: Some(limit),
                message: format!(
                    "{locale}/{field}: length {len} exceeds maximum limit of {limit} characters"
                ),
            });
        }
    }
}

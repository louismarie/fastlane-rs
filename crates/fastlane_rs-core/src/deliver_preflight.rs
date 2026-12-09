use crate::error::FastlaneError;
use crate::metadata::{
    load_android_metadata, load_ios_metadata, validate_android_metadata, validate_ios_metadata,
    AndroidMetadata, IosMetadata, MetadataIssue, MetadataSeverity, MetadataValidationReport,
    ANDROID_CHANGELOG_MAX_CHARS, ANDROID_FULL_DESCRIPTION_MAX_CHARS,
    ANDROID_SHORT_DESCRIPTION_MAX_CHARS, ANDROID_TITLE_MAX_CHARS, IOS_DESCRIPTION_MAX_CHARS,
    IOS_KEYWORDS_MAX_CHARS, IOS_NAME_MAX_CHARS, IOS_PROMOTIONAL_TEXT_MAX_CHARS,
    IOS_RELEASE_NOTES_MAX_CHARS, IOS_SUBTITLE_MAX_CHARS,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const IOS_MAX_SCREENSHOTS_PER_SLOT: usize = 10;
pub const ANDROID_MAX_SCREENSHOTS_PER_SLOT: usize = 8;
pub const ANDROID_MIN_SCREENSHOT_PX: u32 = 320;
pub const ANDROID_MAX_SCREENSHOT_PX: u32 = 3840;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    Png,
    Jpeg,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageHeaderInfo {
    pub format: ImageFormat,
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: Option<u8>,
    pub has_alpha: bool,
    pub progressive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenshotInspection {
    pub locale: String,
    pub path: String,
    pub format: Option<ImageFormat>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub has_alpha: bool,
    pub detected_slot: Option<String>,
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliverPreflightReport {
    pub platform: String,
    pub valid: bool,
    pub metadata: MetadataValidationReport,
    pub screenshots: Vec<ScreenshotInspection>,
    pub screenshot_errors: Vec<MetadataIssue>,
    pub screenshot_warnings: Vec<MetadataIssue>,
}

/// Inspect raw PNG or JPEG image bytes without decoding full pixel buffers.
/// Detects PNG `IHDR` dimensions, color type, alpha channel (`color_type` 4/6 or `tRNS` chunk),
/// and JPEG `SOF0`/`SOF1`/`SOF2`/`SOF3` dimensions.
pub fn inspect_image_header(bytes: &[u8]) -> Result<ImageHeaderInfo, FastlaneError> {
    if bytes.starts_with(PNG_SIGNATURE) {
        return inspect_png_header(bytes);
    }
    if bytes.len() >= 2 && bytes.first() == Some(&0xFF) && bytes.get(1) == Some(&0xD8) {
        return inspect_jpeg_header(bytes);
    }
    Err(FastlaneError::ScreenshotError {
        message: "unsupported image format: expected PNG or JPEG signature".to_string(),
    })
}

fn inspect_png_header(bytes: &[u8]) -> Result<ImageHeaderInfo, FastlaneError> {
    // 8-byte sig + 4-byte length + 4-byte "IHDR" + 13-byte IHDR data + 4-byte CRC = 33 bytes min
    if bytes.len() < 33 {
        return Err(FastlaneError::ScreenshotError {
            message: format!(
                "truncated PNG file ({} bytes, minimum 33 bytes for IHDR)",
                bytes.len()
            ),
        });
    }
    let ihdr_len = read_be_u32(bytes, 8)?;
    let ihdr_tag = bytes.get(12..16).unwrap_or(&[]);
    if ihdr_tag != b"IHDR" || ihdr_len != 13 {
        return Err(FastlaneError::ScreenshotError {
            message: "invalid PNG header: first chunk must be 13-byte IHDR".to_string(),
        });
    }
    let width = read_be_u32(bytes, 16)?;
    let height = read_be_u32(bytes, 20)?;
    let bit_depth = bytes.get(24).copied().unwrap_or(0);
    let color_type = bytes.get(25).copied().unwrap_or(0);
    if width == 0 || height == 0 {
        return Err(FastlaneError::ScreenshotError {
            message: format!("invalid PNG dimensions {width}x{height}"),
        });
    }

    // Color types: 0=Grayscale, 2=RGB, 3=Indexed, 4=Grayscale+Alpha, 6=RGBA
    let mut has_alpha = matches!(color_type, 4 | 6);

    // Scan subsequent chunk headers (bounded) to detect `tRNS` transparency chunk on color types 0/2/3
    let mut pos = 33usize;
    let mut chunks_scanned = 0usize;
    while pos + 12 <= bytes.len() && chunks_scanned < 256 {
        chunks_scanned += 1;
        let chunk_len = read_be_u32(bytes, pos)? as usize;
        let chunk_type = bytes.get(pos + 4..pos + 8).unwrap_or(&[]);
        if chunk_type == b"tRNS" {
            has_alpha = true;
            break;
        }
        if chunk_type == b"IDAT" || chunk_type == b"IEND" {
            break;
        }
        let Some(next_pos) = pos.checked_add(12).and_then(|v| v.checked_add(chunk_len)) else {
            break;
        };
        if next_pos > bytes.len() {
            break;
        }
        pos = next_pos;
    }

    Ok(ImageHeaderInfo {
        format: ImageFormat::Png,
        width,
        height,
        bit_depth,
        color_type: Some(color_type),
        has_alpha,
        progressive: false,
    })
}

fn inspect_jpeg_header(bytes: &[u8]) -> Result<ImageHeaderInfo, FastlaneError> {
    let mut pos = 2usize; // after SOI 0xFF 0xD8
    let mut segments = 0usize;
    while pos + 1 < bytes.len() && segments < 2048 {
        segments += 1;
        // Skip fill 0xFF bytes until marker
        if bytes.get(pos) != Some(&0xFF) {
            return Err(FastlaneError::ScreenshotError {
                message: format!("malformed JPEG stream at byte offset {pos}"),
            });
        }
        while pos < bytes.len() && bytes.get(pos) == Some(&0xFF) {
            pos += 1;
        }
        let Some(&marker) = bytes.get(pos) else {
            break;
        };
        pos += 1;

        // Standalone markers without length
        if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            // EOI or SOS before SOF
            break;
        }

        let seg_len = read_be_u16(bytes, pos)? as usize;
        if seg_len < 2 || pos.saturating_add(seg_len) > bytes.len() {
            return Err(FastlaneError::ScreenshotError {
                message: format!(
                    "truncated JPEG segment 0xFF{marker:02X} (length {seg_len}) at offset {pos}"
                ),
            });
        }

        // SOF0 (baseline), SOF1 (extended sequential), SOF2 (progressive), SOF3 (lossless)
        if matches!(marker, 0xC0..=0xC3) {
            if seg_len < 7 {
                return Err(FastlaneError::ScreenshotError {
                    message: "truncated JPEG SOF segment".to_string(),
                });
            }
            let precision = bytes.get(pos + 2).copied().unwrap_or(8);
            let height = u32::from(read_be_u16(bytes, pos + 3)?);
            let width = u32::from(read_be_u16(bytes, pos + 5)?);
            if width == 0 || height == 0 {
                return Err(FastlaneError::ScreenshotError {
                    message: format!("invalid JPEG dimensions {width}x{height}"),
                });
            }
            return Ok(ImageHeaderInfo {
                format: ImageFormat::Jpeg,
                width,
                height,
                bit_depth: precision,
                color_type: None,
                has_alpha: false,
                progressive: marker == 0xC2,
            });
        }

        pos = pos.saturating_add(seg_len);
    }

    Err(FastlaneError::ScreenshotError {
        message: "JPEG missing SOF0/SOF2 frame header".to_string(),
    })
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, FastlaneError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| FastlaneError::ScreenshotError {
            message: format!("unexpected EOF reading u32 at offset {offset}"),
        })?;
    Ok(u32::from_be_bytes([
        slice.first().copied().unwrap_or(0),
        slice.get(1).copied().unwrap_or(0),
        slice.get(2).copied().unwrap_or(0),
        slice.get(3).copied().unwrap_or(0),
    ]))
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Result<u16, FastlaneError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| FastlaneError::ScreenshotError {
            message: format!("unexpected EOF reading u16 at offset {offset}"),
        })?;
    Ok(u16::from_be_bytes([
        slice.first().copied().unwrap_or(0),
        slice.get(1).copied().unwrap_or(0),
    ]))
}

/// Build a valid minimal PNG byte buffer with the specified dimensions, color type
/// (`2` = RGB no alpha, `6` = RGBA with alpha, `4` = Grayscale+Alpha, `3` = Indexed), and optional `tRNS` chunk.
pub fn build_minimal_png(width: u32, height: u32, color_type: u8, with_trns: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PNG_SIGNATURE);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(color_type);
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_png_chunk(&mut out, b"IHDR", &ihdr);

    if with_trns {
        push_png_chunk(&mut out, b"tRNS", &[0x00]);
    }
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    let crc = crate::zip::crc32_ieee(&crc_input);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Build a valid minimal JPEG byte buffer with a `SOF0` (baseline) or `SOF2` (progressive) header.
pub fn build_minimal_jpeg(width: u16, height: u16, progressive: bool) -> Vec<u8> {
    let mut out = Vec::new();
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);
    // APP0 JFIF header
    out.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    // SOF0 or SOF2 (length 11 = 2 + 1 precision + 2 height + 2 width + 1 components + 3*1)
    let sof_marker = if progressive { 0xC2 } else { 0xC0 };
    out.extend_from_slice(&[0xFF, sof_marker, 0x00, 0x0B, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
    // EOI
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

// ---------------------------------------------------------------------------
// Official App Store & Google Play Screenshot Slot Rules
// ---------------------------------------------------------------------------

/// Classify `(width, height)` into an official Apple App Store Connect display slot name.
pub fn classify_ios_screenshot_slot(width: u32, height: u32) -> Option<&'static str> {
    match (width, height) {
        (1320, 2868) | (2868, 1320) | (1290, 2796) | (2796, 1290) | (1260, 2736) | (2736, 1260) => {
            Some("APP_IPHONE_67")
        }
        (1284, 2778) | (2778, 1284) | (1242, 2688) | (2688, 1242) => Some("APP_IPHONE_65"),
        (1179, 2556) | (2556, 1179) | (1170, 2532) | (2532, 1170) | (1125, 2436) | (2436, 1125) => {
            Some("APP_IPHONE_58")
        }
        (1242, 2208) | (2208, 1242) => Some("APP_IPHONE_55"),
        (750, 1334) | (1334, 750) => Some("APP_IPHONE_47"),
        (2064, 2752) | (2752, 2064) | (2048, 2732) | (2732, 2048) => Some("APP_IPAD_PRO_3GEN_129"),
        (1668, 2388) | (2388, 1668) | (1668, 2420) | (2420, 1668) | (1640, 2360) | (2360, 1640) => {
            Some("APP_IPAD_PRO_3GEN_11")
        }
        (1920, 1080) | (3840, 2160) => Some("APP_APPLE_TV"),
        (1280, 800) | (1440, 900) | (2560, 1600) | (2880, 1800) => Some("APP_DESKTOP"),
        _ => None,
    }
}

/// Validate a map of iOS screenshots (`"en-US/1_iphone67.png"` -> raw bytes) plus iOS metadata.
pub fn preflight_ios_deliver(
    meta: &IosMetadata,
    screenshots: &BTreeMap<String, Vec<u8>>,
) -> DeliverPreflightReport {
    let meta_report = validate_ios_metadata(meta);
    let mut inspections = Vec::new();
    let mut screenshot_errors = Vec::new();
    let mut screenshot_warnings = Vec::new();
    let mut slot_counts: BTreeMap<(String, String), usize> = BTreeMap::new();

    for (rel_path, bytes) in screenshots {
        let normalized = rel_path.trim_start_matches("./").replace('\\', "/");
        let (locale, file_part) = normalized
            .split_once('/')
            .map(|(l, r)| (l.to_string(), r.to_string()))
            .unwrap_or_else(|| ("default".to_string(), normalized.clone()));

        let mut errs = Vec::new();
        let mut warns = Vec::new();

        match inspect_image_header(bytes) {
            Ok(info) => {
                if info.format == ImageFormat::Png && info.has_alpha {
                    let msg = format!(
                        "{normalized}: App Store rejects PNG screenshots with an alpha channel (color_type={:?})",
                        info.color_type
                    );
                    errs.push(msg.clone());
                    screenshot_errors.push(MetadataIssue {
                        severity: MetadataSeverity::Error,
                        locale: Some(locale.clone()),
                        field: format!("screenshots/{file_part}"),
                        length: bytes.len(),
                        limit: None,
                        message: msg,
                    });
                }

                let slot = classify_ios_screenshot_slot(info.width, info.height);
                if let Some(slot_name) = slot {
                    let count = slot_counts
                        .entry((locale.clone(), slot_name.to_string()))
                        .or_insert(0);
                    *count += 1;
                    if *count > IOS_MAX_SCREENSHOTS_PER_SLOT {
                        let msg = format!(
                            "{normalized}: locale '{locale}' slot '{slot_name}' exceeds Apple limit of {IOS_MAX_SCREENSHOTS_PER_SLOT} screenshots"
                        );
                        errs.push(msg.clone());
                        screenshot_errors.push(MetadataIssue {
                            severity: MetadataSeverity::Error,
                            locale: Some(locale.clone()),
                            field: format!("screenshots/{slot_name}"),
                            length: *count,
                            limit: Some(IOS_MAX_SCREENSHOTS_PER_SLOT),
                            message: msg,
                        });
                    }
                } else {
                    let msg = format!(
                        "{normalized}: unsupported App Store screenshot dimensions {}x{} (expected official iPhone/iPad/TV/Mac slot)",
                        info.width, info.height
                    );
                    errs.push(msg.clone());
                    screenshot_errors.push(MetadataIssue {
                        severity: MetadataSeverity::Error,
                        locale: Some(locale.clone()),
                        field: format!("screenshots/{file_part}"),
                        length: info.width as usize,
                        limit: None,
                        message: msg,
                    });
                }

                if info.progressive {
                    let msg = format!(
                        "{normalized}: progressive JPEG detected; baseline JPEG or non-alpha PNG is recommended for App Store Connect"
                    );
                    warns.push(msg.clone());
                    screenshot_warnings.push(MetadataIssue {
                        severity: MetadataSeverity::Warning,
                        locale: Some(locale.clone()),
                        field: format!("screenshots/{file_part}"),
                        length: bytes.len(),
                        limit: None,
                        message: msg,
                    });
                }

                inspections.push(ScreenshotInspection {
                    locale,
                    path: normalized,
                    format: Some(info.format),
                    width: Some(info.width),
                    height: Some(info.height),
                    has_alpha: info.has_alpha,
                    detected_slot: slot.map(String::from),
                    valid: errs.is_empty(),
                    errors: errs,
                    warnings: warns,
                });
            }
            Err(e) => {
                let msg = format!("{normalized}: {e}");
                errs.push(msg.clone());
                screenshot_errors.push(MetadataIssue {
                    severity: MetadataSeverity::Error,
                    locale: Some(locale.clone()),
                    field: format!("screenshots/{file_part}"),
                    length: bytes.len(),
                    limit: None,
                    message: msg,
                });
                inspections.push(ScreenshotInspection {
                    locale,
                    path: normalized,
                    format: None,
                    width: None,
                    height: None,
                    has_alpha: false,
                    detected_slot: None,
                    valid: false,
                    errors: errs,
                    warnings: warns,
                });
            }
        }
    }

    let valid = meta_report.valid && screenshot_errors.is_empty();
    DeliverPreflightReport {
        platform: "ios".to_string(),
        valid,
        metadata: meta_report,
        screenshots: inspections,
        screenshot_errors,
        screenshot_warnings,
    }
}

/// Validate Android `supply` metadata + screenshots (`"en-US/images/phoneScreenshots/1.png"` -> raw bytes).
pub fn preflight_android_supply(
    meta: &AndroidMetadata,
    screenshots: &BTreeMap<String, Vec<u8>>,
) -> DeliverPreflightReport {
    let meta_report = validate_android_metadata(meta);
    let mut inspections = Vec::new();
    let mut screenshot_errors = Vec::new();
    let screenshot_warnings = Vec::new();
    let mut slot_counts: BTreeMap<(String, String), usize> = BTreeMap::new();

    for (rel_path, bytes) in screenshots {
        let normalized = rel_path.trim_start_matches("./").replace('\\', "/");
        let stripped = normalized.strip_prefix("android/").unwrap_or(&normalized);
        let parts: Vec<&str> = stripped.split('/').collect();
        let locale = parts.first().copied().unwrap_or("default").to_string();

        // Detect Google Play asset slot from path segments
        let slot_name = if normalized.contains("featureGraphic") {
            "featureGraphic".to_string()
        } else if normalized.contains("/icon.") || normalized.ends_with("icon.png") {
            "icon".to_string()
        } else if normalized.contains("sevenInchScreenshots") {
            "sevenInchScreenshots".to_string()
        } else if normalized.contains("tenInchScreenshots") {
            "tenInchScreenshots".to_string()
        } else if normalized.contains("tvScreenshots") {
            "tvScreenshots".to_string()
        } else if normalized.contains("wearScreenshots") {
            "wearScreenshots".to_string()
        } else {
            "phoneScreenshots".to_string()
        };

        let mut errs = Vec::new();
        let warns = Vec::new();

        match inspect_image_header(bytes) {
            Ok(info) => {
                match slot_name.as_str() {
                    "featureGraphic" => {
                        if (info.width, info.height) != (1024, 500) {
                            let msg = format!(
                                "{normalized}: Google Play featureGraphic must be exactly 1024x500 (got {}x{})",
                                info.width, info.height
                            );
                            errs.push(msg.clone());
                            screenshot_errors.push(MetadataIssue {
                                severity: MetadataSeverity::Error,
                                locale: Some(locale.clone()),
                                field: normalized.clone(),
                                length: info.width as usize,
                                limit: Some(1024),
                                message: msg,
                            });
                        }
                    }
                    "icon" => {
                        if (info.width, info.height) != (512, 512) {
                            let msg = format!(
                                "{normalized}: Google Play hi-res icon must be exactly 512x512 (got {}x{})",
                                info.width, info.height
                            );
                            errs.push(msg.clone());
                            screenshot_errors.push(MetadataIssue {
                                severity: MetadataSeverity::Error,
                                locale: Some(locale.clone()),
                                field: normalized.clone(),
                                length: info.width as usize,
                                limit: Some(512),
                                message: msg,
                            });
                        }
                    }
                    _ => {
                        let min_dim = info.width.min(info.height);
                        let max_dim = info.width.max(info.height);
                        if min_dim < ANDROID_MIN_SCREENSHOT_PX
                            || max_dim > ANDROID_MAX_SCREENSHOT_PX
                        {
                            let msg = format!(
                                "{normalized}: Google Play screenshot dimensions {}x{} must be within {ANDROID_MIN_SCREENSHOT_PX}..={ANDROID_MAX_SCREENSHOT_PX} px",
                                info.width, info.height
                            );
                            errs.push(msg.clone());
                            screenshot_errors.push(MetadataIssue {
                                severity: MetadataSeverity::Error,
                                locale: Some(locale.clone()),
                                field: normalized.clone(),
                                length: max_dim as usize,
                                limit: Some(ANDROID_MAX_SCREENSHOT_PX as usize),
                                message: msg,
                            });
                        }
                        if max_dim > min_dim.saturating_mul(2) {
                            let msg = format!(
                                "{normalized}: Google Play screenshot aspect ratio {}x{} exceeds 2:1 maximum",
                                info.width, info.height
                            );
                            errs.push(msg.clone());
                            screenshot_errors.push(MetadataIssue {
                                severity: MetadataSeverity::Error,
                                locale: Some(locale.clone()),
                                field: normalized.clone(),
                                length: max_dim as usize,
                                limit: Some(min_dim.saturating_mul(2) as usize),
                                message: msg,
                            });
                        }
                        let count = slot_counts
                            .entry((locale.clone(), slot_name.clone()))
                            .or_insert(0);
                        *count += 1;
                        if *count > ANDROID_MAX_SCREENSHOTS_PER_SLOT {
                            let msg = format!(
                                "{normalized}: locale '{locale}' slot '{slot_name}' exceeds Google Play limit of {ANDROID_MAX_SCREENSHOTS_PER_SLOT} screenshots"
                            );
                            errs.push(msg.clone());
                            screenshot_errors.push(MetadataIssue {
                                severity: MetadataSeverity::Error,
                                locale: Some(locale.clone()),
                                field: format!("screenshots/{slot_name}"),
                                length: *count,
                                limit: Some(ANDROID_MAX_SCREENSHOTS_PER_SLOT),
                                message: msg,
                            });
                        }
                    }
                }

                inspections.push(ScreenshotInspection {
                    locale,
                    path: normalized,
                    format: Some(info.format),
                    width: Some(info.width),
                    height: Some(info.height),
                    has_alpha: info.has_alpha,
                    detected_slot: Some(slot_name),
                    valid: errs.is_empty(),
                    errors: errs,
                    warnings: warns,
                });
            }
            Err(e) => {
                let msg = format!("{normalized}: {e}");
                errs.push(msg.clone());
                screenshot_errors.push(MetadataIssue {
                    severity: MetadataSeverity::Error,
                    locale: Some(locale.clone()),
                    field: normalized.clone(),
                    length: bytes.len(),
                    limit: None,
                    message: msg,
                });
                inspections.push(ScreenshotInspection {
                    locale,
                    path: normalized,
                    format: None,
                    width: None,
                    height: None,
                    has_alpha: false,
                    detected_slot: Some(slot_name),
                    valid: false,
                    errors: errs,
                    warnings: warns,
                });
            }
        }
    }

    let valid = meta_report.valid && screenshot_errors.is_empty();
    DeliverPreflightReport {
        platform: "android".to_string(),
        valid,
        metadata: meta_report,
        screenshots: inspections,
        screenshot_errors,
        screenshot_warnings,
    }
}

/// Recursively load `.png`, `.jpg`, `.jpeg` files from a screenshots directory into a deterministic map.
pub fn load_screenshots_dir(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, FastlaneError> {
    let mut out = BTreeMap::new();
    if !root.exists() {
        return Ok(out);
    }
    collect_images_recursive(root, root, &mut out, 0)?;
    Ok(out)
}

fn collect_images_recursive(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
    depth: usize,
) -> Result<(), FastlaneError> {
    if depth > 8 {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_images_recursive(base, &p, out, depth + 1)?;
        } else if p.is_file() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            if matches!(ext.as_deref(), Some("png" | "jpg" | "jpeg")) {
                if let Ok(rel) = p.strip_prefix(base) {
                    let key = rel.to_string_lossy().replace('\\', "/");
                    out.insert(key, fs::read(&p)?);
                }
            }
        }
    }
    Ok(())
}

/// Load and run full disk-based iOS `deliver` preflight.
pub fn preflight_ios_dir(
    metadata_dir: &Path,
    screenshots_dir: Option<&Path>,
) -> Result<(IosMetadata, DeliverPreflightReport), FastlaneError> {
    let meta = load_ios_metadata(metadata_dir)?;
    let shots = match screenshots_dir {
        Some(dir) => load_screenshots_dir(dir)?,
        None => BTreeMap::new(),
    };
    let report = preflight_ios_deliver(&meta, &shots);
    Ok((meta, report))
}

/// Load and run full disk-based Android `supply` preflight.
pub fn preflight_android_dir(
    metadata_dir: &Path,
    screenshots_dir: Option<&Path>,
) -> Result<(AndroidMetadata, DeliverPreflightReport), FastlaneError> {
    let meta = load_android_metadata(metadata_dir)?;
    let shots = match screenshots_dir {
        Some(dir) => load_screenshots_dir(dir)?,
        None => BTreeMap::new(),
    };
    let report = preflight_android_supply(&meta, &shots);
    Ok((meta, report))
}

// ---------------------------------------------------------------------------
// Safe XSS-Escaped Static HTML Release Preview Generator
// ---------------------------------------------------------------------------

/// Escape all HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS injection.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Sanitize a URL for safe use in an `<a href="...">` attribute.
/// Only allows `http://` and `https://` URLs; rejects `javascript:`, `data:`, etc.
pub fn sanitize_href(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        Some(escape_html(trimmed))
    } else {
        None
    }
}

/// Render a self-contained, deterministic, XSS-safe static HTML5 release preview report
/// for iOS (`deliver`) or Android (`supply`) preflight validation.
pub fn render_deliver_html_preview(
    report: &DeliverPreflightReport,
    ios_meta: Option<&IosMetadata>,
    android_meta: Option<&AndroidMetadata>,
) -> String {
    let total_errors = report.metadata.errors.len() + report.screenshot_errors.len();
    let total_warnings = report.metadata.warnings.len() + report.screenshot_warnings.len();
    let status_text = if report.valid { "PASS" } else { "FAIL" };
    let status_class = if report.valid { "pass" } else { "fail" };

    let mut html = String::with_capacity(4096);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str(&format!(
        "<title>fastlane-rs Release Preview ({})</title>\n",
        escape_html(&report.platform)
    ));
    html.push_str(
        "<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ddd;padding:.5rem;text-align:left}.pass{color:#15803d;font-weight:700}.fail{color:#b91c1c;font-weight:700}.warn{color:#b45309}.card{border:1px solid #e5e7eb;border-radius:8px;padding:1rem;margin:1rem 0}pre{white-space:pre-wrap;background:#f9fafb;padding:.75rem;border-radius:4px}</style>\n",
    );
    html.push_str("</head>\n<body>\n");
    html.push_str(&format!(
        "<h1>Release Preflight Preview — {} <span class=\"{status_class}\">[{status_text}]</span></h1>\n",
        escape_html(&report.platform)
    ));
    html.push_str(&format!(
        "<p>Locales: {} | Screenshots: {} | Errors: {} | Warnings: {}</p>\n",
        report.metadata.locale_count,
        report.screenshots.len(),
        total_errors,
        total_warnings
    ));

    // Issues section
    if total_errors > 0 || total_warnings > 0 {
        html.push_str("<h2>Validation Issues</h2>\n<ul>\n");
        for issue in report
            .metadata
            .errors
            .iter()
            .chain(report.screenshot_errors.iter())
        {
            html.push_str(&format!(
                "<li class=\"fail\"><strong>ERROR</strong> [{}]: {}</li>\n",
                escape_html(&issue.field),
                escape_html(&issue.message)
            ));
        }
        for issue in report
            .metadata
            .warnings
            .iter()
            .chain(report.screenshot_warnings.iter())
        {
            html.push_str(&format!(
                "<li class=\"warn\"><strong>WARN</strong> [{}]: {}</li>\n",
                escape_html(&issue.field),
                escape_html(&issue.message)
            ));
        }
        html.push_str("</ul>\n");
    }

    // Metadata cards
    if let Some(meta) = ios_meta {
        html.push_str("<h2>iOS Metadata (deliver)</h2>\n");
        for (locale, data) in &meta.locales {
            html.push_str(&format!(
                "<div class=\"card\"><h3>Locale: {}</h3>\n<table><tbody>\n",
                escape_html(locale)
            ));
            push_meta_row(
                &mut html,
                "Name",
                data.name.as_deref(),
                Some(IOS_NAME_MAX_CHARS),
            );
            push_meta_row(
                &mut html,
                "Subtitle",
                data.subtitle.as_deref(),
                Some(IOS_SUBTITLE_MAX_CHARS),
            );
            push_meta_row(
                &mut html,
                "Keywords",
                data.keywords.as_deref(),
                Some(IOS_KEYWORDS_MAX_CHARS),
            );
            push_meta_row(
                &mut html,
                "Promotional Text",
                data.promotional_text.as_deref(),
                Some(IOS_PROMOTIONAL_TEXT_MAX_CHARS),
            );
            push_meta_row(
                &mut html,
                "Description",
                data.description.as_deref(),
                Some(IOS_DESCRIPTION_MAX_CHARS),
            );
            push_meta_row(
                &mut html,
                "Release Notes",
                data.release_notes.as_deref(),
                Some(IOS_RELEASE_NOTES_MAX_CHARS),
            );
            push_url_row(&mut html, "Support URL", data.support_url.as_deref());
            push_url_row(&mut html, "Marketing URL", data.marketing_url.as_deref());
            push_url_row(&mut html, "Privacy URL", data.privacy_url.as_deref());
            html.push_str("</tbody></table></div>\n");
        }
    }

    if let Some(meta) = android_meta {
        html.push_str("<h2>Android Metadata (supply)</h2>\n");
        for (locale, data) in &meta.locales {
            html.push_str(&format!(
                "<div class=\"card\"><h3>Locale: {}</h3>\n<table><tbody>\n",
                escape_html(locale)
            ));
            push_meta_row(
                &mut html,
                "Title",
                data.title.as_deref(),
                Some(ANDROID_TITLE_MAX_CHARS),
            );
            push_meta_row(
                &mut html,
                "Short Description",
                data.short_description.as_deref(),
                Some(ANDROID_SHORT_DESCRIPTION_MAX_CHARS),
            );
            push_meta_row(
                &mut html,
                "Full Description",
                data.full_description.as_deref(),
                Some(ANDROID_FULL_DESCRIPTION_MAX_CHARS),
            );
            push_meta_row(
                &mut html,
                "Default Changelog",
                data.default_changelog.as_deref(),
                Some(ANDROID_CHANGELOG_MAX_CHARS),
            );
            for (vc, text) in &data.changelogs {
                push_meta_row(
                    &mut html,
                    &format!("Changelog ({vc})"),
                    Some(text.as_str()),
                    Some(ANDROID_CHANGELOG_MAX_CHARS),
                );
            }
            html.push_str("</tbody></table></div>\n");
        }
    }

    // Screenshots table
    if !report.screenshots.is_empty() {
        html.push_str("<h2>Screenshots</h2>\n<table><thead><tr><th>Locale</th><th>File</th><th>Format</th><th>Dimensions</th><th>Alpha</th><th>Slot</th><th>Status</th></tr></thead><tbody>\n");
        for shot in &report.screenshots {
            let fmt = match shot.format {
                Some(ImageFormat::Png) => "PNG",
                Some(ImageFormat::Jpeg) => "JPEG",
                None => "INVALID",
            };
            let dims = match (shot.width, shot.height) {
                (Some(w), Some(h)) => format!("{w}x{h}"),
                _ => "-".to_string(),
            };
            let alpha = if shot.has_alpha { "YES" } else { "no" };
            let slot = shot.detected_slot.as_deref().unwrap_or("UNSUPPORTED");
            let st_cls = if shot.valid { "pass" } else { "fail" };
            let st_txt = if shot.valid { "OK" } else { "FAIL" };
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{fmt}</td><td>{dims}</td><td>{alpha}</td><td>{}</td><td class=\"{st_cls}\">{st_txt}</td></tr>\n",
                escape_html(&shot.locale),
                escape_html(&shot.path),
                escape_html(slot)
            ));
        }
        html.push_str("</tbody></table>\n");
    }

    html.push_str("</body>\n</html>\n");
    html
}

fn push_meta_row(html: &mut String, label: &str, value: Option<&str>, limit: Option<usize>) {
    if let Some(text) = value {
        let count = text.chars().count();
        let count_str = match limit {
            Some(max) => format!("{count}/{max}"),
            None => count.to_string(),
        };
        html.push_str(&format!(
            "<tr><th>{} ({count_str})</th><td><pre>{}</pre></td></tr>\n",
            escape_html(label),
            escape_html(text)
        ));
    }
}

fn push_url_row(html: &mut String, label: &str, value: Option<&str>) {
    if let Some(raw) = value {
        let cell = match sanitize_href(raw) {
            Some(safe_href) => format!(
                "<a href=\"{safe_href}\" rel=\"noopener noreferrer\">{}</a>",
                escape_html(raw)
            ),
            None => format!(
                "<span class=\"fail\">{} (unsafe URL blocked)</span>",
                escape_html(raw)
            ),
        };
        html.push_str(&format!(
            "<tr><th>{}</th><td>{cell}</td></tr>\n",
            escape_html(label)
        ));
    }
}

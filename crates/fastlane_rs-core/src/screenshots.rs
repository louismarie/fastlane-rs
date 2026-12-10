//! Native Pure-Rust PNG/JPEG App Store Connect & Google Play Screenshot Preflight Validator.
//!
//! Zero external image decoding crates (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`):
//! - Native PNG binary header parser: validates 8-byte signature, 13-byte `IHDR` chunk (width,
//!   height, legal `(color_type, bit_depth)` matrix, compression/filter/interlace fields, and
//!   IEEE CRC-32), plus bounded chunk walk detecting `tRNS` transparency, `iCCP`, and `sRGB`.
//! - Native JPEG binary header parser: validates SOI `0xFF 0xD8`, walks APP/EXIF/COM/DQT/DHT
//!   segments cleanly, extracts `SOF0` (baseline) / `SOF1` / `SOF2` (progressive) / `SOF3` width,
//!   height, sample precision, and color component count (catching unsupported 4-component CMYK).
//! - Validates multi-locale screenshot & graphic sets against exact Apple App Store Connect
//!   display sizes (`1320x2868`, `1290x2796`, `1242x2688`, `2064x2752`, etc., `1024x1024` opaque
//!   icon, alpha-channel rejection, <=10/slot) and Google Play rules (`16:9`–`9:16` phone/tablet
//!   aspect ratio, `320..=3840` px bounds, `1024x500` opaque feature graphic, `512x512` PNG icon,
//!   <=8/slot, required locales & minimum asset counts).

use crate::deliver_preflight::load_screenshots_dir;
use crate::error::FastlaneError;
use crate::zip::crc32_ieee;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
pub const IOS_MAX_PER_SLOT: usize = 10;
pub const PLAY_MAX_PER_SLOT: usize = 8;
pub const PLAY_MIN_DIMENSION_PX: u32 = 320;
pub const PLAY_MAX_DIMENSION_PX: u32 = 3840;
pub const PLAY_FEATURE_GRAPHIC_WIDTH: u32 = 1024;
pub const PLAY_FEATURE_GRAPHIC_HEIGHT: u32 = 500;
pub const PLAY_ICON_SIZE: u32 = 512;
pub const PLAY_TV_BANNER_WIDTH: u32 = 1280;
pub const PLAY_TV_BANNER_HEIGHT: u32 = 720;
pub const IOS_MARKETING_ICON_SIZE: u32 = 1024;

const MAX_PNG_CHUNKS_TO_SCAN: usize = 512;
const MAX_JPEG_SEGMENTS_TO_SCAN: usize = 2048;

/// Target store platform for screenshot preflight validation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ScreenshotPlatform {
    Ios,
    Android,
}

impl ScreenshotPlatform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Android => "android",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, FastlaneError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ios" | "apple" | "app-store" | "appstore" | "deliver" => Ok(Self::Ios),
            "android" | "google-play" | "play" | "supply" => Ok(Self::Android),
            other => Err(FastlaneError::ScreenshotError {
                message: format!(
                    "unsupported screenshot platform '{other}' (expected 'ios' or 'android')"
                ),
            }),
        }
    }
}

/// Detected raster format from magic bytes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NativeImageFormat {
    Png,
    Jpeg,
}

/// PNG IHDR color type per ISO/IEC 15948.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PngColorType {
    Grayscale,
    Rgb,
    Indexed,
    GrayscaleAlpha,
    Rgba,
}

impl PngColorType {
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Grayscale),
            2 => Some(Self::Rgb),
            3 => Some(Self::Indexed),
            4 => Some(Self::GrayscaleAlpha),
            6 => Some(Self::Rgba),
            _ => None,
        }
    }

    pub fn code(&self) -> u8 {
        match self {
            Self::Grayscale => 0,
            Self::Rgb => 2,
            Self::Indexed => 3,
            Self::GrayscaleAlpha => 4,
            Self::Rgba => 6,
        }
    }

    pub fn has_native_alpha(&self) -> bool {
        matches!(self, Self::GrayscaleAlpha | Self::Rgba)
    }

    pub fn valid_bit_depth(&self, depth: u8) -> bool {
        match self {
            Self::Grayscale => matches!(depth, 1 | 2 | 4 | 8 | 16),
            Self::Rgb | Self::GrayscaleAlpha | Self::Rgba => matches!(depth, 8 | 16),
            Self::Indexed => matches!(depth, 1 | 2 | 4 | 8),
        }
    }
}

/// Parsed native PNG or JPEG header metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeImageHeader {
    pub format: NativeImageFormat,
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub png_color_type: Option<PngColorType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub png_color_type_code: Option<u8>,
    pub has_alpha: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpha_reason: Option<String>,
    pub has_trns_chunk: bool,
    pub has_icc_profile: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jpeg_sof_marker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jpeg_components: Option<u8>,
    pub progressive: bool,
    pub aspect_ratio_label: String,
}

/// Severity for screenshot preflight diagnostics.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ScreenshotSeverity {
    Error,
    Warning,
}

/// Individual validation diagnostic for screenshot preflight.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenshotIssue {
    pub severity: ScreenshotSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itms_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
}

/// Policy options for App Store Connect or Google Play screenshot preflight validation.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenshotValidationOptions {
    /// Locales that MUST be present with valid screenshots (e.g. `["en-US", "fr-FR"]`).
    #[serde(default)]
    pub required_locales: Vec<String>,
    /// Specific display slots required in every required locale (e.g. `["APP_IPHONE_69", "APP_IPAD_PRO_3GEN_129"]`).
    #[serde(default)]
    pub required_slots: Vec<String>,
    /// Minimum valid screenshots required per locale (default: `1` for iOS, `2` for Google Play phone screenshots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_screenshots_per_locale: Option<usize>,
    /// Require a valid `1024x500` `featureGraphic` per required locale (Android).
    #[serde(default)]
    pub require_feature_graphic: bool,
    /// Require a valid app icon (`1024x1024` opaque PNG on iOS, `512x512` PNG on Android) per required locale.
    #[serde(default)]
    pub require_icon: bool,
    /// Allow legacy `2:1` max aspect ratio on Google Play instead of stricter `16:9`–`9:16` (default `false`).
    #[serde(default)]
    pub allow_play_2_to_1_aspect: bool,
    /// Optional maximum file size in bytes per screenshot (0 / None disables).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_size_bytes: Option<usize>,
}

/// Per-asset inspection outcome.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenshotAssetReport {
    pub path: String,
    pub locale: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    pub file_size_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<NativeImageHeader>,
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// Per-locale coverage summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocaleScreenshotSummary {
    pub locale: String,
    pub total_assets: usize,
    pub valid_screenshots: usize,
    pub slot_counts: BTreeMap<String, usize>,
    pub has_feature_graphic: bool,
    pub has_icon: bool,
    pub valid: bool,
}

/// Full deterministic screenshot preflight report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenshotPreflightReport {
    pub platform: ScreenshotPlatform,
    pub valid: bool,
    pub total_assets: usize,
    pub valid_assets: usize,
    pub invalid_assets: usize,
    pub locales_found: Vec<String>,
    pub missing_required_locales: Vec<String>,
    pub locale_summaries: BTreeMap<String, LocaleScreenshotSummary>,
    pub assets: Vec<ScreenshotAssetReport>,
    pub errors: Vec<ScreenshotIssue>,
    pub warnings: Vec<ScreenshotIssue>,
}

// ---------------------------------------------------------------------------
// Native PNG / JPEG Binary Header Parsers & Builders
// ---------------------------------------------------------------------------

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, FastlaneError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| FastlaneError::ScreenshotError {
            message: "integer overflow reading u32".to_string(),
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| FastlaneError::ScreenshotError {
            message: format!("unexpected EOF reading u32 at byte offset {offset}"),
        })?;
    Ok(u32::from_be_bytes([
        slice.first().copied().unwrap_or(0),
        slice.get(1).copied().unwrap_or(0),
        slice.get(2).copied().unwrap_or(0),
        slice.get(3).copied().unwrap_or(0),
    ]))
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Result<u16, FastlaneError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| FastlaneError::ScreenshotError {
            message: "integer overflow reading u16".to_string(),
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| FastlaneError::ScreenshotError {
            message: format!("unexpected EOF reading u16 at byte offset {offset}"),
        })?;
    Ok(u16::from_be_bytes([
        slice.first().copied().unwrap_or(0),
        slice.get(1).copied().unwrap_or(0),
    ]))
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

fn format_aspect_ratio(width: u32, height: u32) -> String {
    let g = gcd_u32(width, height);
    format!("{}:{}", width / g, height / g)
}

/// Auto-detect and parse raw PNG or JPEG image header bytes in pure safe Rust.
pub fn parse_image_header(bytes: &[u8]) -> Result<NativeImageHeader, FastlaneError> {
    if bytes.starts_with(PNG_MAGIC) {
        return parse_png_header(bytes);
    }
    if bytes.len() >= 2 && bytes.first() == Some(&0xFF) && bytes.get(1) == Some(&0xD8) {
        return parse_jpeg_header(bytes);
    }
    Err(FastlaneError::ScreenshotError {
        message: "unsupported image format: expected PNG (\\x89PNG) or JPEG (0xFFD8) signature"
            .to_string(),
    })
}

/// Parse a raw PNG file header (`IHDR` + CRC-32 + chunk scan for `tRNS`/`iCCP`/`sRGB`).
pub fn parse_png_header(bytes: &[u8]) -> Result<NativeImageHeader, FastlaneError> {
    if !bytes.starts_with(PNG_MAGIC) {
        return Err(FastlaneError::ScreenshotError {
            message: "invalid PNG signature".to_string(),
        });
    }
    // 8 sig + 4 len + 4 "IHDR" + 13 data + 4 crc = 33 bytes
    if bytes.len() < 33 {
        return Err(FastlaneError::ScreenshotError {
            message: format!(
                "truncated PNG file ({} bytes; minimum 33 bytes required for IHDR)",
                bytes.len()
            ),
        });
    }
    let ihdr_len = read_be_u32(bytes, 8)?;
    let ihdr_type = bytes.get(12..16).unwrap_or(&[]);
    if ihdr_type != b"IHDR" || ihdr_len != 13 {
        return Err(FastlaneError::ScreenshotError {
            message: format!("invalid PNG first chunk: expected 13-byte IHDR, got len={ihdr_len}"),
        });
    }

    // Verify IHDR CRC-32 over chunk_type + chunk_data (bytes 12..29)
    let crc_region = bytes
        .get(12..29)
        .ok_or_else(|| FastlaneError::ScreenshotError {
            message: "truncated PNG IHDR payload".to_string(),
        })?;
    let expected_crc = crc32_ieee(crc_region);
    let actual_crc = read_be_u32(bytes, 29)?;
    if actual_crc != expected_crc {
        return Err(FastlaneError::ScreenshotError {
            message: format!(
                "corrupt PNG IHDR CRC-32 (got 0x{actual_crc:08x}, expected 0x{expected_crc:08x})"
            ),
        });
    }

    let width = read_be_u32(bytes, 16)?;
    let height = read_be_u32(bytes, 20)?;
    let bit_depth = bytes.get(24).copied().unwrap_or(0);
    let color_code = bytes.get(25).copied().unwrap_or(255);
    let compression = bytes.get(26).copied().unwrap_or(255);
    let filter = bytes.get(27).copied().unwrap_or(255);
    let interlace = bytes.get(28).copied().unwrap_or(255);

    if width == 0 || height == 0 {
        return Err(FastlaneError::ScreenshotError {
            message: format!("invalid PNG dimensions {width}x{height}"),
        });
    }
    let color_type =
        PngColorType::from_code(color_code).ok_or_else(|| FastlaneError::ScreenshotError {
            message: format!("invalid PNG IHDR color_type {color_code}"),
        })?;
    if !color_type.valid_bit_depth(bit_depth) {
        return Err(FastlaneError::ScreenshotError {
            message: format!(
                "invalid PNG IHDR bit_depth {bit_depth} for color_type {:?} ({color_code})",
                color_type
            ),
        });
    }
    if compression != 0 || filter != 0 || interlace > 1 {
        return Err(FastlaneError::ScreenshotError {
            message: format!(
                "invalid PNG IHDR method bytes (compression={compression}, filter={filter}, interlace={interlace})"
            ),
        });
    }

    let mut has_alpha = color_type.has_native_alpha();
    let mut alpha_reason = match color_type {
        PngColorType::Rgba => Some("RGBA color_type=6".to_string()),
        PngColorType::GrayscaleAlpha => Some("Grayscale+Alpha color_type=4".to_string()),
        _ => None,
    };
    let mut has_trns_chunk = false;
    let mut has_icc_profile = false;

    let mut pos = 33usize;
    let mut scanned = 0usize;
    while pos.saturating_add(12) <= bytes.len() && scanned < MAX_PNG_CHUNKS_TO_SCAN {
        scanned += 1;
        let chunk_len = read_be_u32(bytes, pos)? as usize;
        let chunk_type = bytes.get(pos + 4..pos + 8).unwrap_or(&[]);
        if chunk_type == b"tRNS" {
            has_trns_chunk = true;
            has_alpha = true;
            if alpha_reason.is_none() {
                alpha_reason = Some("tRNS transparency chunk".to_string());
            }
        } else if chunk_type == b"iCCP" || chunk_type == b"sRGB" {
            has_icc_profile = true;
        } else if chunk_type == b"IDAT" || chunk_type == b"IEND" {
            break;
        }
        let Some(next) = pos.checked_add(12).and_then(|v| v.checked_add(chunk_len)) else {
            break;
        };
        if next > bytes.len() {
            break;
        }
        pos = next;
    }

    Ok(NativeImageHeader {
        format: NativeImageFormat::Png,
        width,
        height,
        bit_depth,
        png_color_type: Some(color_type),
        png_color_type_code: Some(color_code),
        has_alpha,
        alpha_reason,
        has_trns_chunk,
        has_icc_profile,
        jpeg_sof_marker: None,
        jpeg_components: None,
        progressive: false,
        aspect_ratio_label: format_aspect_ratio(width, height),
    })
}

/// Parse a raw JPEG header walking markers up to `SOF0` / `SOF1` / `SOF2` / `SOF3`.
pub fn parse_jpeg_header(bytes: &[u8]) -> Result<NativeImageHeader, FastlaneError> {
    if bytes.len() < 4 || bytes.first() != Some(&0xFF) || bytes.get(1) != Some(&0xD8) {
        return Err(FastlaneError::ScreenshotError {
            message: "invalid JPEG SOI marker (expected 0xFF 0xD8)".to_string(),
        });
    }

    let mut pos = 2usize;
    let mut segments = 0usize;
    let mut has_icc_profile = false;

    while pos.saturating_add(1) < bytes.len() && segments < MAX_JPEG_SEGMENTS_TO_SCAN {
        segments += 1;
        if bytes.get(pos) != Some(&0xFF) {
            return Err(FastlaneError::ScreenshotError {
                message: format!("malformed JPEG stream at byte offset {pos} (expected 0xFF)"),
            });
        }
        while pos < bytes.len() && bytes.get(pos) == Some(&0xFF) {
            pos += 1;
        }
        let Some(&marker) = bytes.get(pos) else {
            break;
        };
        pos += 1;

        // Standalone markers with no length field
        if marker == 0x00 || marker == 0x01 || marker == 0xD8 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            // EOI or SOS before SOF
            break;
        }

        let seg_len = read_be_u16(bytes, pos)? as usize;
        let seg_end = pos
            .checked_add(seg_len)
            .ok_or_else(|| FastlaneError::ScreenshotError {
                message: "JPEG segment length overflow".to_string(),
            })?;
        if seg_len < 2 || seg_end > bytes.len() {
            return Err(FastlaneError::ScreenshotError {
                message: format!(
                    "truncated JPEG segment 0xFF{marker:02X} (length {seg_len}) at offset {pos}"
                ),
            });
        }

        // APP2 ICC_PROFILE detection
        if marker == 0xE2
            && seg_len >= 14
            && bytes
                .get(pos + 2..pos + 14)
                .is_some_and(|sig| sig == b"ICC_PROFILE\0")
        {
            has_icc_profile = true;
        }

        // SOF0 (0xC0 baseline), SOF1 (0xC1 extended), SOF2 (0xC2 progressive), SOF3 (0xC3 lossless)
        if matches!(marker, 0xC0..=0xC3) {
            if seg_len < 8 {
                return Err(FastlaneError::ScreenshotError {
                    message: format!("truncated JPEG SOF segment 0xFF{marker:02X}"),
                });
            }
            let precision = bytes.get(pos + 2).copied().unwrap_or(8);
            let height = u32::from(read_be_u16(bytes, pos + 3)?);
            let width = u32::from(read_be_u16(bytes, pos + 5)?);
            let components = bytes.get(pos + 7).copied().unwrap_or(0);
            if width == 0 || height == 0 {
                return Err(FastlaneError::ScreenshotError {
                    message: format!("invalid JPEG dimensions {width}x{height}"),
                });
            }
            if components == 0 {
                return Err(FastlaneError::ScreenshotError {
                    message: "invalid JPEG SOF with 0 color components".to_string(),
                });
            }
            let sof_label = match marker {
                0xC0 => "SOF0",
                0xC1 => "SOF1",
                0xC2 => "SOF2",
                _ => "SOF3",
            };
            return Ok(NativeImageHeader {
                format: NativeImageFormat::Jpeg,
                width,
                height,
                bit_depth: precision,
                png_color_type: None,
                png_color_type_code: None,
                has_alpha: false,
                alpha_reason: None,
                has_trns_chunk: false,
                has_icc_profile,
                jpeg_sof_marker: Some(sof_label.to_string()),
                jpeg_components: Some(components),
                progressive: marker == 0xC2,
                aspect_ratio_label: format_aspect_ratio(width, height),
            });
        }

        pos = seg_end;
    }

    Err(FastlaneError::ScreenshotError {
        message: "JPEG stream missing SOF0/SOF2 frame header".to_string(),
    })
}

/// Build a valid minimal PNG with real IEEE CRC-32 for testing & synthetic fixture generation.
pub fn build_png_bytes(width: u32, height: u32, color_type: u8, with_trns: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PNG_MAGIC);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit_depth
    ihdr.push(color_type);
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_png_chunk(&mut out, b"IHDR", &ihdr);

    if with_trns {
        let trns_payload: &[u8] = match color_type {
            0 => &[0x00, 0x00],
            2 => &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            _ => &[0x00],
        };
        push_png_chunk(&mut out, b"tRNS", trns_payload);
    }
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_in = Vec::with_capacity(4 + data.len());
    crc_in.extend_from_slice(chunk_type);
    crc_in.extend_from_slice(data);
    let crc = crc32_ieee(&crc_in);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Build a valid minimal JPEG with configurable `SOF0` vs `SOF2`, color component count
/// (`3` = YCbCr/RGB, `4` = CMYK), and optional APP1/COM filler segments before SOF.
pub fn build_jpeg_bytes(
    width: u16,
    height: u16,
    progressive: bool,
    components: u8,
    with_exif_and_com: bool,
) -> Vec<u8> {
    let comps = components.max(1);
    let mut out = Vec::new();
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);
    // APP0 JFIF
    out.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    if with_exif_and_com {
        // APP1 Exif marker
        let exif = b"Exif\0\0MM\x00\x2a";
        let len = (exif.len() + 2) as u16;
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(exif);
        // COM comment marker
        let comment = b"fastlane-rs-fixture";
        let clen = (comment.len() + 2) as u16;
        out.extend_from_slice(&[0xFF, 0xFE]);
        out.extend_from_slice(&clen.to_be_bytes());
        out.extend_from_slice(comment);
    }
    let sof_marker = if progressive { 0xC2 } else { 0xC0 };
    let sof_len = (8 + usize::from(comps) * 3) as u16;
    out.extend_from_slice(&[0xFF, sof_marker]);
    out.extend_from_slice(&sof_len.to_be_bytes());
    out.push(8); // precision
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.push(comps);
    for idx in 1..=comps {
        out.push(idx);
        out.push(0x11);
        out.push(0x00);
    }
    // EOI
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

// ---------------------------------------------------------------------------
// Exact Apple App Store Connect & Google Play Asset Classification Rules
// ---------------------------------------------------------------------------

/// Classify `(width, height)` into an official Apple App Store Connect screenshot display slot.
pub fn classify_app_store_slot(width: u32, height: u32) -> Option<&'static str> {
    match (width, height) {
        // iPhone 6.9" (iPhone 16 Pro Max / 17 Pro Max)
        (1320, 2868) | (2868, 1320) | (1260, 2736) | (2736, 1260) => Some("APP_IPHONE_69"),
        // iPhone 6.7" (iPhone 15/14 Pro Max)
        (1290, 2796) | (2796, 1290) => Some("APP_IPHONE_67"),
        // iPhone 6.5" (iPhone 14 Plus / 11 Pro Max / XS Max)
        (1284, 2778) | (2778, 1284) | (1242, 2688) | (2688, 1242) => Some("APP_IPHONE_65"),
        // iPhone 6.1" (iPhone 15/14/13/12)
        (1179, 2556) | (2556, 1179) | (1170, 2532) | (2532, 1170) => Some("APP_IPHONE_61"),
        // iPhone 5.8" (iPhone X/XS/11 Pro)
        (1125, 2436) | (2436, 1125) => Some("APP_IPHONE_58"),
        // iPhone 5.5" (iPhone 8 Plus)
        (1242, 2208) | (2208, 1242) => Some("APP_IPHONE_55"),
        // iPhone 4.7" (iPhone SE / 8)
        (750, 1334) | (1334, 750) => Some("APP_IPHONE_47"),
        // iPad Pro 13" / 12.9"
        (2064, 2752) | (2752, 2064) | (2048, 2732) | (2732, 2048) => Some("APP_IPAD_PRO_3GEN_129"),
        // iPad Pro 11" / iPad Air
        (1668, 2388) | (2388, 1668) | (1668, 2420) | (2420, 1668) | (1640, 2360) | (2360, 1640) => {
            Some("APP_IPAD_PRO_3GEN_11")
        }
        // Apple TV
        (1920, 1080) | (3840, 2160) => Some("APP_APPLE_TV"),
        // macOS App Store
        (1280, 800) | (1440, 900) | (2560, 1600) | (2880, 1800) => Some("APP_DESKTOP"),
        // Apple Watch Ultra & Series 10 / 9 / 8
        (410, 502) | (422, 514) => Some("APP_WATCH_ULTRA"),
        (416, 496) | (396, 484) | (368, 448) => Some("APP_WATCH_SERIES_10"),
        _ => None,
    }
}

/// Check whether `(width, height)` satisfies Google Play's `16:9`–`9:16` aspect ratio rule
/// (or optional relaxed `2:1` cap when `allow_2_to_1` is true) using exact integer arithmetic.
pub fn is_valid_play_aspect_ratio(width: u32, height: u32, allow_2_to_1: bool) -> bool {
    if width == 0 || height == 0 {
        return false;
    }
    let long = u64::from(width.max(height));
    let short = u64::from(width.min(height));
    if allow_2_to_1 {
        long <= short.saturating_mul(2)
    } else {
        // 16:9 <-> 9:16  ==>  long / short <= 16 / 9  ==>  long * 9 <= short * 16
        long.saturating_mul(9) <= short.saturating_mul(16)
    }
}

fn is_ios_icon_path(normalized: &str) -> bool {
    let lower = normalized.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or(&lower);
    lower.contains("/appicon/")
        || filename == "icon.png"
        || filename == "icon.jpg"
        || filename == "icon.jpeg"
        || filename == "app_icon.png"
        || filename == "app_icon.jpg"
        || filename == "icon_1024.png"
        || filename == "appstore_icon.png"
}

fn classify_play_slot_from_path(normalized: &str) -> &'static str {
    let lower = normalized.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or(&lower);
    if lower.contains("featuregraphic") || filename.starts_with("feature_graphic") {
        "featureGraphic"
    } else if lower.contains("tvbanner") || filename.starts_with("tv_banner") {
        "tvBanner"
    } else if filename == "icon.png"
        || filename == "icon.jpg"
        || filename == "icon.jpeg"
        || lower.contains("/icon.")
    {
        "icon"
    } else if lower.contains("seveninchscreenshots") || lower.contains("tablet7") {
        "sevenInchScreenshots"
    } else if lower.contains("teninchscreenshots") || lower.contains("tablet10") {
        "tenInchScreenshots"
    } else if lower.contains("tvscreenshots") {
        "tvScreenshots"
    } else if lower.contains("wearscreenshots") {
        "wearScreenshots"
    } else {
        "phoneScreenshots"
    }
}

fn extract_locale_from_path(normalized: &str, platform: ScreenshotPlatform) -> String {
    let trimmed = normalized.trim_start_matches("./");
    let stripped = match platform {
        ScreenshotPlatform::Android => trimmed.strip_prefix("android/").unwrap_or(trimmed),
        ScreenshotPlatform::Ios => trimmed.strip_prefix("ios/").unwrap_or(trimmed),
    };
    stripped
        .split_once('/')
        .map(|(loc, _)| loc.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string())
}

#[derive(Default)]
struct IssueSink {
    errors: Vec<ScreenshotIssue>,
    warnings: Vec<ScreenshotIssue>,
}

impl IssueSink {
    fn push(
        &mut self,
        severity: ScreenshotSeverity,
        code: &str,
        itms_code: Option<&str>,
        locale: Option<&str>,
        path: Option<&str>,
        message: String,
    ) {
        let issue = ScreenshotIssue {
            severity,
            code: code.to_string(),
            itms_code: itms_code.map(String::from),
            locale: locale.map(String::from),
            path: path.map(String::from),
            message,
        };
        match severity {
            ScreenshotSeverity::Error => self.errors.push(issue),
            ScreenshotSeverity::Warning => self.warnings.push(issue),
        }
    }
}

/// Validate an in-memory map of relative asset paths (`"en-US/1_iphone69.png"` or
/// `"en-US/images/phoneScreenshots/1.png"`) -> raw image bytes against App Store Connect or
/// Google Play screenshot & visual asset rules.
pub fn validate_screenshots_map(
    platform: ScreenshotPlatform,
    assets: &BTreeMap<String, Vec<u8>>,
    opts: &ScreenshotValidationOptions,
) -> ScreenshotPreflightReport {
    let mut sink = IssueSink::default();
    let mut asset_reports = Vec::with_capacity(assets.len());
    let mut locale_summaries: BTreeMap<String, LocaleScreenshotSummary> = BTreeMap::new();
    let mut slot_counts: BTreeMap<(String, String), usize> = BTreeMap::new();

    for (raw_path, bytes) in assets {
        let normalized = raw_path.trim_start_matches("./").replace('\\', "/");
        let locale = extract_locale_from_path(&normalized, platform);
        let summary =
            locale_summaries
                .entry(locale.clone())
                .or_insert_with(|| LocaleScreenshotSummary {
                    locale: locale.clone(),
                    total_assets: 0,
                    valid_screenshots: 0,
                    slot_counts: BTreeMap::new(),
                    has_feature_graphic: false,
                    has_icon: false,
                    valid: true,
                });
        summary.total_assets += 1;

        let mut asset_errs = Vec::new();
        let mut asset_warns = Vec::new();

        if let Some(max_bytes) = opts.max_file_size_bytes {
            if max_bytes > 0 && bytes.len() > max_bytes {
                let msg = format!(
                    "{normalized}: file size {} bytes exceeds maximum allowed {max_bytes} bytes",
                    bytes.len()
                );
                asset_errs.push(msg.clone());
                sink.push(
                    ScreenshotSeverity::Error,
                    "screenshot_file_too_large",
                    None,
                    Some(&locale),
                    Some(&normalized),
                    msg,
                );
            }
        }

        match parse_image_header(bytes) {
            Ok(header) => {
                // Reject 4-component CMYK JPEGs on both platforms
                if header.format == NativeImageFormat::Jpeg && header.jpeg_components == Some(4) {
                    let msg = format!(
                        "{normalized}: CMYK 4-component JPEG is rejected by mobile app stores (convert to sRGB)"
                    );
                    asset_errs.push(msg.clone());
                    sink.push(
                        ScreenshotSeverity::Error,
                        "unsupported_cmyk_jpeg",
                        None,
                        Some(&locale),
                        Some(&normalized),
                        msg,
                    );
                }

                let detected_slot: Option<String> = match platform {
                    ScreenshotPlatform::Ios => {
                        if is_ios_icon_path(&normalized) {
                            if header.format != NativeImageFormat::Png {
                                let msg = format!(
                                    "{normalized}: App Store marketing icon must be PNG (got {:?})",
                                    header.format
                                );
                                asset_errs.push(msg.clone());
                                sink.push(
                                    ScreenshotSeverity::Error,
                                    "ios_icon_must_be_png",
                                    Some("ITMS-90022"),
                                    Some(&locale),
                                    Some(&normalized),
                                    msg,
                                );
                            }
                            if (header.width, header.height)
                                != (IOS_MARKETING_ICON_SIZE, IOS_MARKETING_ICON_SIZE)
                            {
                                let msg = format!(
                                    "{normalized}: App Store marketing icon must be exactly 1024x1024 (got {}x{})",
                                    header.width, header.height
                                );
                                asset_errs.push(msg.clone());
                                sink.push(
                                    ScreenshotSeverity::Error,
                                    "ios_icon_dimensions",
                                    Some("ITMS-90022"),
                                    Some(&locale),
                                    Some(&normalized),
                                    msg,
                                );
                            }
                            if header.has_alpha {
                                let msg = format!(
                                    "{normalized}: ITMS-90717 App Store marketing icon must NOT contain an alpha channel ({})",
                                    header.alpha_reason.as_deref().unwrap_or("alpha")
                                );
                                asset_errs.push(msg.clone());
                                sink.push(
                                    ScreenshotSeverity::Error,
                                    "ios_icon_alpha_forbidden",
                                    Some("ITMS-90717"),
                                    Some(&locale),
                                    Some(&normalized),
                                    msg,
                                );
                            }
                            if asset_errs.is_empty() {
                                summary.has_icon = true;
                            }
                            Some("APP_STORE_ICON".to_string())
                        } else {
                            // Standard App Store Connect screenshot
                            if header.format == NativeImageFormat::Png && header.has_alpha {
                                let msg = format!(
                                    "{normalized}: App Store Connect rejects PNG screenshots with alpha channel ({})",
                                    header.alpha_reason.as_deref().unwrap_or("alpha")
                                );
                                asset_errs.push(msg.clone());
                                sink.push(
                                    ScreenshotSeverity::Error,
                                    "ios_screenshot_alpha_forbidden",
                                    None,
                                    Some(&locale),
                                    Some(&normalized),
                                    msg,
                                );
                            }
                            if header.progressive {
                                let msg = format!(
                                    "{normalized}: progressive JPEG (SOF2) detected; baseline JPEG (SOF0) or opaque PNG is recommended for App Store Connect"
                                );
                                asset_warns.push(msg.clone());
                                sink.push(
                                    ScreenshotSeverity::Warning,
                                    "ios_progressive_jpeg",
                                    None,
                                    Some(&locale),
                                    Some(&normalized),
                                    msg,
                                );
                            }
                            match classify_app_store_slot(header.width, header.height) {
                                Some(slot_name) => {
                                    let count = slot_counts
                                        .entry((locale.clone(), slot_name.to_string()))
                                        .or_insert(0);
                                    *count += 1;
                                    if *count > IOS_MAX_PER_SLOT {
                                        let msg = format!(
                                            "{normalized}: locale '{locale}' slot '{slot_name}' exceeds App Store limit of {IOS_MAX_PER_SLOT} screenshots (count={count})"
                                        );
                                        asset_errs.push(msg.clone());
                                        sink.push(
                                            ScreenshotSeverity::Error,
                                            "ios_slot_max_exceeded",
                                            None,
                                            Some(&locale),
                                            Some(&normalized),
                                            msg,
                                        );
                                    }
                                    if asset_errs.is_empty() {
                                        summary.valid_screenshots += 1;
                                        *summary
                                            .slot_counts
                                            .entry(slot_name.to_string())
                                            .or_insert(0) += 1;
                                    }
                                    Some(slot_name.to_string())
                                }
                                None => {
                                    let msg = format!(
                                        "{normalized}: unsupported App Store Connect screenshot dimensions {}x{} (expected official iPhone/iPad/Watch/TV/Mac display size)",
                                        header.width, header.height
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "ios_unsupported_dimensions",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                    None
                                }
                            }
                        }
                    }
                    ScreenshotPlatform::Android => {
                        let slot_name = classify_play_slot_from_path(&normalized);
                        match slot_name {
                            "featureGraphic" => {
                                if (header.width, header.height)
                                    != (PLAY_FEATURE_GRAPHIC_WIDTH, PLAY_FEATURE_GRAPHIC_HEIGHT)
                                {
                                    let msg = format!(
                                        "{normalized}: Google Play featureGraphic must be exactly 1024x500 (got {}x{})",
                                        header.width, header.height
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "play_feature_graphic_dimensions",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                }
                                if header.has_alpha {
                                    let msg = format!(
                                        "{normalized}: Google Play featureGraphic must be JPEG or 24-bit PNG without alpha ({})",
                                        header.alpha_reason.as_deref().unwrap_or("alpha")
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "play_feature_graphic_alpha_forbidden",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                }
                                if asset_errs.is_empty() {
                                    summary.has_feature_graphic = true;
                                }
                            }
                            "icon" => {
                                if header.format != NativeImageFormat::Png {
                                    let msg = format!(
                                        "{normalized}: Google Play hi-res app icon must be 32-bit PNG (got {:?})",
                                        header.format
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "play_icon_must_be_png",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                }
                                if (header.width, header.height) != (PLAY_ICON_SIZE, PLAY_ICON_SIZE)
                                {
                                    let msg = format!(
                                        "{normalized}: Google Play hi-res app icon must be exactly 512x512 (got {}x{})",
                                        header.width, header.height
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "play_icon_dimensions",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                }
                                if asset_errs.is_empty() {
                                    summary.has_icon = true;
                                }
                            }
                            "tvBanner" => {
                                if (header.width, header.height)
                                    != (PLAY_TV_BANNER_WIDTH, PLAY_TV_BANNER_HEIGHT)
                                {
                                    let msg = format!(
                                        "{normalized}: Google Play TV banner must be exactly 1280x720 (got {}x{})",
                                        header.width, header.height
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "play_tv_banner_dimensions",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                }
                            }
                            _ => {
                                let min_dim = header.width.min(header.height);
                                let max_dim = header.width.max(header.height);
                                if min_dim < PLAY_MIN_DIMENSION_PX
                                    || max_dim > PLAY_MAX_DIMENSION_PX
                                {
                                    let msg = format!(
                                        "{normalized}: Google Play screenshot dimensions {}x{} must be within {PLAY_MIN_DIMENSION_PX}..={PLAY_MAX_DIMENSION_PX} px",
                                        header.width, header.height
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "play_screenshot_dimensions_out_of_range",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                }
                                if !is_valid_play_aspect_ratio(
                                    header.width,
                                    header.height,
                                    opts.allow_play_2_to_1_aspect,
                                ) {
                                    let limit_str = if opts.allow_play_2_to_1_aspect {
                                        "2:1"
                                    } else {
                                        "16:9–9:16"
                                    };
                                    let msg = format!(
                                        "{normalized}: Google Play screenshot aspect ratio {}x{} ({}) violates required {limit_str} bounds",
                                        header.width, header.height, header.aspect_ratio_label
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "play_screenshot_aspect_ratio",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                }
                                let count = slot_counts
                                    .entry((locale.clone(), slot_name.to_string()))
                                    .or_insert(0);
                                *count += 1;
                                if *count > PLAY_MAX_PER_SLOT {
                                    let msg = format!(
                                        "{normalized}: locale '{locale}' slot '{slot_name}' exceeds Google Play limit of {PLAY_MAX_PER_SLOT} screenshots (count={count})"
                                    );
                                    asset_errs.push(msg.clone());
                                    sink.push(
                                        ScreenshotSeverity::Error,
                                        "play_slot_max_exceeded",
                                        None,
                                        Some(&locale),
                                        Some(&normalized),
                                        msg,
                                    );
                                }
                                if asset_errs.is_empty() {
                                    summary.valid_screenshots += 1;
                                    *summary
                                        .slot_counts
                                        .entry(slot_name.to_string())
                                        .or_insert(0) += 1;
                                }
                            }
                        }
                        Some(slot_name.to_string())
                    }
                };

                let asset_ok = asset_errs.is_empty();
                if !asset_ok {
                    summary.valid = false;
                }
                asset_reports.push(ScreenshotAssetReport {
                    path: normalized,
                    locale,
                    slot: detected_slot,
                    file_size_bytes: bytes.len(),
                    header: Some(header),
                    valid: asset_ok,
                    errors: asset_errs,
                    warnings: asset_warns,
                });
            }
            Err(e) => {
                let msg = format!("{normalized}: {e}");
                asset_errs.push(msg.clone());
                sink.push(
                    ScreenshotSeverity::Error,
                    "malformed_image_header",
                    None,
                    Some(&locale),
                    Some(&normalized),
                    msg,
                );
                summary.valid = false;
                asset_reports.push(ScreenshotAssetReport {
                    path: normalized,
                    locale,
                    slot: None,
                    file_size_bytes: bytes.len(),
                    header: None,
                    valid: false,
                    errors: asset_errs,
                    warnings: asset_warns,
                });
            }
        }
    }

    // Validate required locales, minimum counts, required slots, featureGraphic, and icon
    let min_per_locale = opts.min_screenshots_per_locale.unwrap_or(match platform {
        ScreenshotPlatform::Ios => 1,
        ScreenshotPlatform::Android => 2,
    });

    let mut missing_required_locales = Vec::new();
    let req_locales_sorted: BTreeSet<String> = opts
        .required_locales
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    for req_loc in &req_locales_sorted {
        match locale_summaries.get_mut(req_loc) {
            None => {
                missing_required_locales.push(req_loc.clone());
                sink.push(
                    ScreenshotSeverity::Error,
                    "missing_required_locale",
                    None,
                    Some(req_loc),
                    None,
                    format!("required locale '{req_loc}' has no screenshots present"),
                );
            }
            Some(summary) => {
                if summary.valid_screenshots < min_per_locale {
                    summary.valid = false;
                    sink.push(
                        ScreenshotSeverity::Error,
                        "locale_below_min_screenshots",
                        None,
                        Some(req_loc),
                        None,
                        format!(
                            "locale '{req_loc}' has only {} valid screenshot(s) (minimum required: {min_per_locale})",
                            summary.valid_screenshots
                        ),
                    );
                }
                for req_slot in &opts.required_slots {
                    let count = summary.slot_counts.get(req_slot).copied().unwrap_or(0);
                    if count == 0 {
                        summary.valid = false;
                        sink.push(
                            ScreenshotSeverity::Error,
                            "missing_required_slot",
                            None,
                            Some(req_loc),
                            None,
                            format!(
                                "locale '{req_loc}' is missing required display slot '{req_slot}'"
                            ),
                        );
                    }
                }
                if opts.require_feature_graphic
                    && platform == ScreenshotPlatform::Android
                    && !summary.has_feature_graphic
                {
                    summary.valid = false;
                    sink.push(
                        ScreenshotSeverity::Error,
                        "missing_feature_graphic",
                        None,
                        Some(req_loc),
                        None,
                        format!(
                            "locale '{req_loc}' is missing required 1024x500 Google Play featureGraphic"
                        ),
                    );
                }
                if opts.require_icon && !summary.has_icon {
                    summary.valid = false;
                    let code = match platform {
                        ScreenshotPlatform::Ios => "missing_ios_icon",
                        ScreenshotPlatform::Android => "missing_play_icon",
                    };
                    sink.push(
                        ScreenshotSeverity::Error,
                        code,
                        None,
                        Some(req_loc),
                        None,
                        format!("locale '{req_loc}' is missing required store app icon"),
                    );
                }
            }
        }
    }

    // If required_locales is empty, still check min_screenshots_per_locale & required_slots on every discovered locale
    if req_locales_sorted.is_empty() {
        for (loc, summary) in &mut locale_summaries {
            if opts.min_screenshots_per_locale.is_some()
                && summary.valid_screenshots < min_per_locale
            {
                summary.valid = false;
                sink.push(
                    ScreenshotSeverity::Error,
                    "locale_below_min_screenshots",
                    None,
                    Some(loc),
                    None,
                    format!(
                        "locale '{loc}' has only {} valid screenshot(s) (minimum required: {min_per_locale})",
                        summary.valid_screenshots
                    ),
                );
            }
            for req_slot in &opts.required_slots {
                if summary.slot_counts.get(req_slot).copied().unwrap_or(0) == 0 {
                    summary.valid = false;
                    sink.push(
                        ScreenshotSeverity::Error,
                        "missing_required_slot",
                        None,
                        Some(loc),
                        None,
                        format!("locale '{loc}' is missing required display slot '{req_slot}'"),
                    );
                }
            }
            if opts.require_feature_graphic
                && platform == ScreenshotPlatform::Android
                && !summary.has_feature_graphic
            {
                summary.valid = false;
                sink.push(
                    ScreenshotSeverity::Error,
                    "missing_feature_graphic",
                    None,
                    Some(loc),
                    None,
                    format!(
                        "locale '{loc}' is missing required 1024x500 Google Play featureGraphic"
                    ),
                );
            }
            if opts.require_icon && !summary.has_icon {
                summary.valid = false;
                let code = match platform {
                    ScreenshotPlatform::Ios => "missing_ios_icon",
                    ScreenshotPlatform::Android => "missing_play_icon",
                };
                sink.push(
                    ScreenshotSeverity::Error,
                    code,
                    None,
                    Some(loc),
                    None,
                    format!("locale '{loc}' is missing required store app icon"),
                );
            }
        }
    }

    let locales_found: Vec<String> = locale_summaries.keys().cloned().collect();
    let valid_assets = asset_reports.iter().filter(|a| a.valid).count();
    let invalid_assets = asset_reports.len().saturating_sub(valid_assets);

    ScreenshotPreflightReport {
        platform,
        valid: sink.errors.is_empty(),
        total_assets: asset_reports.len(),
        valid_assets,
        invalid_assets,
        locales_found,
        missing_required_locales,
        locale_summaries,
        assets: asset_reports,
        errors: sink.errors,
        warnings: sink.warnings,
    }
}

/// Load a screenshots directory from disk and run native App Store Connect or Google Play preflight.
pub fn validate_screenshots_dir(
    platform: ScreenshotPlatform,
    dir: &Path,
    opts: &ScreenshotValidationOptions,
) -> Result<ScreenshotPreflightReport, FastlaneError> {
    if !dir.exists() {
        return Err(FastlaneError::ScreenshotError {
            message: format!("screenshots directory '{}' does not exist", dir.display()),
        });
    }
    let assets = load_screenshots_dir(dir)?;
    Ok(validate_screenshots_map(platform, &assets, opts))
}

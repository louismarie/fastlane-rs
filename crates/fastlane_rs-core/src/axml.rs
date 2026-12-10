use crate::error::FastlaneError;
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Android Binary XML (AXML) Chunk & Typed Value Constants (AOSP ResourceTypes)
// ---------------------------------------------------------------------------

pub const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub const RES_XML_TYPE: u16 = 0x0003;
pub const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
pub const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
pub const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
pub const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
pub const RES_XML_CDATA_TYPE: u16 = 0x0104;
pub const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

pub const AXML_STRING_POOL_SORTED_FLAG: u32 = 1 << 0;
pub const AXML_STRING_POOL_UTF8_FLAG: u32 = 1 << 8;

pub const RES_VALUE_TYPE_NULL: u8 = 0x00;
pub const RES_VALUE_TYPE_REFERENCE: u8 = 0x01;
pub const RES_VALUE_TYPE_ATTRIBUTE: u8 = 0x02;
pub const RES_VALUE_TYPE_STRING: u8 = 0x03;
pub const RES_VALUE_TYPE_FLOAT: u8 = 0x04;
pub const RES_VALUE_TYPE_DIMENSION: u8 = 0x05;
pub const RES_VALUE_TYPE_FRACTION: u8 = 0x06;
pub const RES_VALUE_TYPE_INT_DEC: u8 = 0x10;
pub const RES_VALUE_TYPE_INT_HEX: u8 = 0x11;
pub const RES_VALUE_TYPE_INT_BOOLEAN: u8 = 0x12;

// Standard Android framework attribute resource IDs (`android:attr/*`)
pub const ANDROID_ATTR_LABEL: u32 = 0x0101_0001;
pub const ANDROID_ATTR_NAME: u32 = 0x0101_0003;
pub const ANDROID_ATTR_DEBUGGABLE: u32 = 0x0101_000f;
pub const ANDROID_ATTR_EXPORTED: u32 = 0x0101_0010;
pub const ANDROID_ATTR_MIN_SDK_VERSION: u32 = 0x0101_020c;
pub const ANDROID_ATTR_VERSION_CODE: u32 = 0x0101_021b;
pub const ANDROID_ATTR_VERSION_NAME: u32 = 0x0101_021c;
pub const ANDROID_ATTR_TARGET_SDK_VERSION: u32 = 0x0101_0270;
pub const ANDROID_ATTR_ALLOW_BACKUP: u32 = 0x0101_0280;
pub const ANDROID_ATTR_USES_CLEARTEXT_TRAFFIC: u32 = 0x0101_04ec;
pub const ANDROID_ATTR_COMPILE_SDK_VERSION: u32 = 0x0101_0572;

pub const ANDROID_NAMESPACE_URI: &str = "http://schemas.android.com/apk/res/android";

// Strict hardening limits against malformed / adversarial binary chunks
pub const MAX_AXML_STRING_COUNT: usize = 65_536;
pub const MAX_AXML_TOTAL_STRING_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_AXML_RESOURCE_MAP_ENTRIES: usize = 65_536;
pub const MAX_AXML_DEPTH: usize = 64;
pub const MAX_AXML_CHUNKS: usize = 100_000;
pub const MAX_AXML_ATTRS_PER_ELEMENT: usize = 4_096;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AxmlStringPoolEncoding {
    Utf8,
    Utf16Le,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum AxmlValue {
    Null,
    Reference(u32),
    Attribute(u32),
    String(String),
    FloatBits(u32),
    Int(i32),
    IntHex(u32),
    Bool(bool),
    Raw { data_type: u8, data: u32 },
}

impl AxmlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            AxmlValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            AxmlValue::Int(n) => Some(*n as i64),
            AxmlValue::IntHex(u) => Some(*u as i64),
            AxmlValue::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            AxmlValue::Bool(b) => Some(*b),
            AxmlValue::Int(n) => Some(*n != 0),
            AxmlValue::IntHex(u) => Some(*u != 0),
            AxmlValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AxmlAttribute {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_value: Option<String>,
    pub value: AxmlValue,
}

impl AxmlAttribute {
    pub fn string_value(&self) -> Option<&str> {
        self.value.as_str().or(self.raw_value.as_deref())
    }

    pub fn int_value(&self) -> Option<i64> {
        self.value.as_i64().or_else(|| {
            self.raw_value
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok())
        })
    }

    pub fn bool_value(&self) -> Option<bool> {
        self.value.as_bool().or_else(|| {
            self.raw_value
                .as_deref()
                .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                })
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AxmlElement {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
    pub line_number: u32,
    pub attributes: Vec<AxmlAttribute>,
    pub children: Vec<AxmlElement>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AxmlDocument {
    pub string_pool_encoding: AxmlStringPoolEncoding,
    pub string_pool_len: usize,
    pub resource_map: Vec<u32>,
    pub namespaces: BTreeMap<String, String>,
    pub root: Option<AxmlElement>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AxmlManifestInfo {
    pub string_pool_encoding: AxmlStringPoolEncoding,
    pub string_pool_len: usize,
    pub resource_map_len: usize,
    pub package_name: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub min_sdk_version: Option<i64>,
    pub target_sdk_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compile_sdk_version: Option<i64>,
    pub permissions: Vec<String>,
    pub debuggable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_backup: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uses_cleartext_traffic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AxmlPreflightSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AxmlPreflightIssue {
    pub severity: AxmlPreflightSeverity,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AxmlReleasePreflightReport {
    pub release_ready: bool,
    pub manifest: AxmlManifestInfo,
    pub errors: Vec<AxmlPreflightIssue>,
    pub warnings: Vec<AxmlPreflightIssue>,
}

/// Parse a compiled Android Binary XML (`AXML`, `RES_XML_TYPE 0x0003`) chunk stream
/// into a validated element tree with strict bounds, integer-overflow, and depth guards.
pub fn parse_axml_document(bytes: &[u8]) -> Result<AxmlDocument, FastlaneError> {
    if bytes.len() < 8 {
        return Err(FastlaneError::ArchiveError {
            message: "AXML binary chunk too short (< 8 bytes)".to_string(),
        });
    }

    let root_type = read_le_u16(bytes, 0)?;
    let root_header_size = read_le_u16(bytes, 2)? as usize;
    let total_size = read_le_u32(bytes, 4)? as usize;

    if root_type != RES_XML_TYPE {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "invalid AXML root chunk type 0x{root_type:04x} (expected 0x{RES_XML_TYPE:04x})"
            ),
        });
    }
    if root_header_size < 8 || root_header_size > total_size || total_size > bytes.len() {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "invalid AXML root header/size (header={root_header_size}, total={total_size}, len={})",
                bytes.len()
            ),
        });
    }

    let mut strings: Vec<String> = Vec::new();
    let mut string_pool_encoding: Option<AxmlStringPoolEncoding> = None;
    let mut resource_map: Vec<u32> = Vec::new();
    let mut namespaces: BTreeMap<String, String> = BTreeMap::new();
    let mut element_stack: Vec<AxmlElement> = Vec::new();
    let mut root_element: Option<AxmlElement> = None;

    let mut pos = root_header_size;
    let mut chunks_seen = 0usize;

    while pos < total_size {
        if pos.saturating_add(8) > total_size {
            return Err(FastlaneError::ArchiveError {
                message: format!("truncated AXML chunk header at offset {pos}"),
            });
        }
        chunks_seen += 1;
        if chunks_seen > MAX_AXML_CHUNKS {
            return Err(FastlaneError::ArchiveError {
                message: format!("AXML chunk count exceeded limit ({MAX_AXML_CHUNKS})"),
            });
        }

        let chunk_type = read_le_u16(bytes, pos)?;
        let header_size = read_le_u16(bytes, pos + 2)? as usize;
        let chunk_size = read_le_u32(bytes, pos + 4)? as usize;
        let chunk_end = pos
            .checked_add(chunk_size)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: format!("AXML chunk size overflow at offset {pos}"),
            })?;

        if header_size < 8 || chunk_size < header_size || chunk_end > total_size {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "corrupt AXML chunk 0x{chunk_type:04x} at offset {pos} (header={header_size}, size={chunk_size}, total={total_size})"
                ),
            });
        }

        let chunk_slice = bytes
            .get(pos..chunk_end)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: format!("AXML chunk slice out of bounds at offset {pos}"),
            })?;

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                if string_pool_encoding.is_some() {
                    return Err(FastlaneError::ArchiveError {
                        message: "duplicate AXML RES_STRING_POOL_TYPE chunk".to_string(),
                    });
                }
                let (enc, pool) = parse_string_pool_chunk(chunk_slice, header_size)?;
                string_pool_encoding = Some(enc);
                strings = pool;
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                resource_map = parse_resource_map_chunk(chunk_slice, header_size)?;
            }
            RES_XML_START_NAMESPACE_TYPE => {
                if header_size >= 16 && chunk_size >= header_size.saturating_add(8) {
                    let prefix_idx = read_le_u32(chunk_slice, header_size)?;
                    let uri_idx = read_le_u32(chunk_slice, header_size + 4)?;
                    if let (Some(prefix), Some(uri)) = (
                        resolve_optional_string(&strings, prefix_idx)?,
                        resolve_optional_string(&strings, uri_idx)?,
                    ) {
                        namespaces.insert(prefix, uri);
                    }
                }
            }
            RES_XML_END_NAMESPACE_TYPE => {
                // Namespace scope end — validate chunk length only
                if chunk_size < header_size.saturating_add(8) {
                    return Err(FastlaneError::ArchiveError {
                        message: format!("truncated AXML END_NAMESPACE chunk at offset {pos}"),
                    });
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if string_pool_encoding.is_none() {
                    return Err(FastlaneError::ArchiveError {
                        message: "AXML START_ELEMENT encountered before string pool".to_string(),
                    });
                }
                if element_stack.len() >= MAX_AXML_DEPTH {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "AXML element nesting depth exceeded maximum ({MAX_AXML_DEPTH})"
                        ),
                    });
                }
                let elem = parse_start_element_chunk(
                    chunk_slice,
                    header_size,
                    &strings,
                    &resource_map,
                    pos,
                )?;
                element_stack.push(elem);
            }
            RES_XML_END_ELEMENT_TYPE => {
                if header_size < 16 || chunk_size < header_size.saturating_add(8) {
                    return Err(FastlaneError::ArchiveError {
                        message: format!("truncated AXML END_ELEMENT chunk at offset {pos}"),
                    });
                }
                let end_name_idx = read_le_u32(chunk_slice, header_size + 4)?;
                let end_name = resolve_required_string(&strings, end_name_idx, "end element name")?;
                let finished = element_stack.pop().ok_or_else(|| FastlaneError::ArchiveError {
                    message: format!(
                        "unexpected AXML END_ELEMENT '</{end_name}>' with empty element stack at offset {pos}"
                    ),
                })?;
                if finished.name != end_name {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "mismatched AXML END_ELEMENT '</{end_name}>' for open element '<{}>' at offset {pos}",
                            finished.name
                        ),
                    });
                }
                if let Some(parent) = element_stack.last_mut() {
                    parent.children.push(finished);
                } else {
                    root_element = Some(finished);
                }
            }
            RES_XML_CDATA_TYPE => {
                // Valid AXML text node chunk — bounds already verified above
            }
            _ => {
                // Unknown future AOSP chunk type — safely skip using verified chunk_size
            }
        }

        pos = chunk_end;
    }

    if !element_stack.is_empty() {
        let unclosed: Vec<&str> = element_stack.iter().map(|e| e.name.as_str()).collect();
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "truncated AXML document with unclosed elements: {}",
                unclosed.join(" -> ")
            ),
        });
    }

    let encoding = string_pool_encoding.ok_or_else(|| FastlaneError::ArchiveError {
        message: "AXML document missing RES_STRING_POOL_TYPE chunk".to_string(),
    })?;

    Ok(AxmlDocument {
        string_pool_encoding: encoding,
        string_pool_len: strings.len(),
        resource_map,
        namespaces,
        root: root_element,
    })
}

fn parse_string_pool_chunk(
    chunk: &[u8],
    header_size: usize,
) -> Result<(AxmlStringPoolEncoding, Vec<String>), FastlaneError> {
    if header_size < 28 || chunk.len() < 28 {
        return Err(FastlaneError::ArchiveError {
            message: "AXML string pool header too short (< 28 bytes)".to_string(),
        });
    }

    let string_count = read_le_u32(chunk, 8)? as usize;
    let style_count = read_le_u32(chunk, 12)? as usize;
    let flags = read_le_u32(chunk, 16)?;
    let strings_start = read_le_u32(chunk, 20)? as usize;
    let styles_start = read_le_u32(chunk, 24)? as usize;

    if string_count > MAX_AXML_STRING_COUNT {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML string pool count {string_count} exceeds limit ({MAX_AXML_STRING_COUNT})"
            ),
        });
    }
    if style_count > MAX_AXML_STRING_COUNT {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML style pool count {style_count} exceeds limit ({MAX_AXML_STRING_COUNT})"
            ),
        });
    }

    let offset_table_bytes =
        string_count
            .checked_mul(4)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "AXML string offset table size overflow".to_string(),
            })?;
    let offset_table_end =
        header_size
            .checked_add(offset_table_bytes)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "AXML string offset table end overflow".to_string(),
            })?;

    if offset_table_end > chunk.len() {
        return Err(FastlaneError::ArchiveError {
            message: "AXML string offset table extends past chunk boundary".to_string(),
        });
    }

    if string_count > 0 && (strings_start < offset_table_end || strings_start > chunk.len()) {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML strings_start ({strings_start}) out of valid range ({offset_table_end}..={})",
                chunk.len()
            ),
        });
    }
    if styles_start > chunk.len() {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML styles_start ({styles_start}) exceeds chunk length ({})",
                chunk.len()
            ),
        });
    }

    let strings_end = if styles_start > strings_start {
        styles_start
    } else {
        chunk.len()
    };

    let is_utf8 = (flags & AXML_STRING_POOL_UTF8_FLAG) != 0;
    let encoding = if is_utf8 {
        AxmlStringPoolEncoding::Utf8
    } else {
        AxmlStringPoolEncoding::Utf16Le
    };

    let mut out = Vec::with_capacity(string_count);
    let mut total_decoded_bytes = 0usize;

    for i in 0..string_count {
        let off_pos = header_size
            .checked_add(i.saturating_mul(4))
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "AXML string offset index overflow".to_string(),
            })?;
        let rel_off = read_le_u32(chunk, off_pos)? as usize;
        let str_pos =
            strings_start
                .checked_add(rel_off)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "AXML string data offset overflow".to_string(),
                })?;

        if str_pos >= strings_end {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "AXML string #{i} offset ({str_pos}) out of bounds (end={strings_end})"
                ),
            });
        }

        let decoded = if is_utf8 {
            decode_pool_utf8_string(chunk, str_pos, strings_end)?
        } else {
            decode_pool_utf16le_string(chunk, str_pos, strings_end)?
        };

        total_decoded_bytes = total_decoded_bytes.saturating_add(decoded.len());
        if total_decoded_bytes > MAX_AXML_TOTAL_STRING_BYTES {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "AXML decoded string pool exceeded memory cap ({MAX_AXML_TOTAL_STRING_BYTES} bytes)"
                ),
            });
        }
        out.push(decoded);
    }

    Ok((encoding, out))
}

fn decode_pool_utf8_string(
    chunk: &[u8],
    start: usize,
    limit: usize,
) -> Result<String, FastlaneError> {
    let mut p = start;
    let _utf16_len = read_axml_utf8_len(chunk, &mut p, limit)?;
    let byte_len = read_axml_utf8_len(chunk, &mut p, limit)?;
    let end = p
        .checked_add(byte_len)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML UTF-8 string length overflow".to_string(),
        })?;
    if end > limit {
        return Err(FastlaneError::ArchiveError {
            message: format!("AXML UTF-8 string out of bounds (end={end}, limit={limit})"),
        });
    }
    let raw = chunk
        .get(p..end)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML UTF-8 string slice out of bounds".to_string(),
        })?;
    Ok(String::from_utf8_lossy(raw).into_owned())
}

fn read_axml_utf8_len(chunk: &[u8], pos: &mut usize, limit: usize) -> Result<usize, FastlaneError> {
    if *pos >= limit {
        return Err(FastlaneError::ArchiveError {
            message: "AXML UTF-8 length truncated".to_string(),
        });
    }
    let b0 = *chunk.get(*pos).ok_or_else(|| FastlaneError::ArchiveError {
        message: "AXML UTF-8 length EOF".to_string(),
    })? as usize;
    *pos += 1;
    if (b0 & 0x80) != 0 {
        if *pos >= limit {
            return Err(FastlaneError::ArchiveError {
                message: "AXML UTF-8 2-byte length truncated".to_string(),
            });
        }
        let b1 = *chunk.get(*pos).ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML UTF-8 2-byte length EOF".to_string(),
        })? as usize;
        *pos += 1;
        Ok(((b0 & 0x7f) << 8) | b1)
    } else {
        Ok(b0)
    }
}

fn decode_pool_utf16le_string(
    chunk: &[u8],
    start: usize,
    limit: usize,
) -> Result<String, FastlaneError> {
    let mut p = start;
    let unit_len = read_axml_utf16_len(chunk, &mut p, limit)?;
    let byte_len = unit_len
        .checked_mul(2)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML UTF-16LE byte length overflow".to_string(),
        })?;
    let end = p
        .checked_add(byte_len)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML UTF-16LE end offset overflow".to_string(),
        })?;
    if end > limit {
        return Err(FastlaneError::ArchiveError {
            message: format!("AXML UTF-16LE string out of bounds (end={end}, limit={limit})"),
        });
    }
    let raw = chunk
        .get(p..end)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML UTF-16LE string slice out of bounds".to_string(),
        })?;
    let mut units = Vec::with_capacity(unit_len);
    for &[lo, hi] in raw.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes([lo, hi]));
    }
    Ok(String::from_utf16_lossy(&units))
}

fn read_axml_utf16_len(
    chunk: &[u8],
    pos: &mut usize,
    limit: usize,
) -> Result<usize, FastlaneError> {
    if pos.saturating_add(2) > limit {
        return Err(FastlaneError::ArchiveError {
            message: "AXML UTF-16LE length truncated".to_string(),
        });
    }
    let u0 = read_le_u16(chunk, *pos)? as usize;
    *pos += 2;
    if (u0 & 0x8000) != 0 {
        if pos.saturating_add(2) > limit {
            return Err(FastlaneError::ArchiveError {
                message: "AXML UTF-16LE 2-unit length truncated".to_string(),
            });
        }
        let u1 = read_le_u16(chunk, *pos)? as usize;
        *pos += 2;
        Ok(((u0 & 0x7fff) << 16) | u1)
    } else {
        Ok(u0)
    }
}

fn parse_resource_map_chunk(chunk: &[u8], header_size: usize) -> Result<Vec<u32>, FastlaneError> {
    let payload_len = chunk.len().saturating_sub(header_size);
    if !payload_len.is_multiple_of(4) {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML RES_XML_RESOURCE_MAP_TYPE payload length ({payload_len}) not divisible by 4"
            ),
        });
    }
    let count = payload_len / 4;
    if count > MAX_AXML_RESOURCE_MAP_ENTRIES {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML resource map count {count} exceeds limit ({MAX_AXML_RESOURCE_MAP_ENTRIES})"
            ),
        });
    }
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        let off = header_size + i * 4;
        ids.push(read_le_u32(chunk, off)?);
    }
    Ok(ids)
}

fn parse_start_element_chunk(
    chunk: &[u8],
    header_size: usize,
    strings: &[String],
    resource_map: &[u32],
    chunk_offset: usize,
) -> Result<AxmlElement, FastlaneError> {
    if header_size < 16 {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML START_ELEMENT header_size ({header_size}) < 16 at offset {chunk_offset}"
            ),
        });
    }
    if chunk.len() < header_size.saturating_add(20) {
        return Err(FastlaneError::ArchiveError {
            message: format!("truncated AXML START_ELEMENT body at offset {chunk_offset}"),
        });
    }

    let line_number = read_le_u32(chunk, 8)?;
    let body = header_size;
    let ns_idx = read_le_u32(chunk, body)?;
    let name_idx = read_le_u32(chunk, body + 4)?;
    let attr_start = read_le_u16(chunk, body + 8)? as usize;
    let attr_size = read_le_u16(chunk, body + 10)? as usize;
    let attr_count = read_le_u16(chunk, body + 12)? as usize;

    if attr_count > MAX_AXML_ATTRS_PER_ELEMENT {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML START_ELEMENT attribute count ({attr_count}) exceeds limit ({MAX_AXML_ATTRS_PER_ELEMENT})"
            ),
        });
    }
    if attr_count > 0 && attr_size < 20 {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "invalid AXML attribute stride ({attr_size} < 20) at offset {chunk_offset}"
            ),
        });
    }

    let namespace = resolve_optional_string(strings, ns_idx)?;
    let name = resolve_required_string(strings, name_idx, "element name")?;

    let attrs_base = body
        .checked_add(attr_start)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML attribute base offset overflow".to_string(),
        })?;

    let mut attributes = Vec::with_capacity(attr_count);
    for i in 0..attr_count {
        let a_off = attrs_base
            .checked_add(i.saturating_mul(attr_size))
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "AXML attribute offset overflow".to_string(),
            })?;
        let a_end = a_off
            .checked_add(20)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "AXML attribute end offset overflow".to_string(),
            })?;
        if a_end > chunk.len() {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "AXML attribute #{i} out of bounds in element '<{name}>' at offset {chunk_offset}"
                ),
            });
        }

        let attr_ns_idx = read_le_u32(chunk, a_off)?;
        let attr_name_idx = read_le_u32(chunk, a_off + 4)?;
        let raw_val_idx = read_le_u32(chunk, a_off + 8)?;
        let res_val_size = read_le_u16(chunk, a_off + 12)?;
        if res_val_size < 8 {
            return Err(FastlaneError::ArchiveError {
                message: format!("invalid AXML Res_value size ({res_val_size} < 8) in '<{name}>'"),
            });
        }
        let data_type = *chunk
            .get(a_off + 15)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "AXML Res_value data_type EOF".to_string(),
            })?;
        let data = read_le_u32(chunk, a_off + 16)?;

        let attr_namespace = resolve_optional_string(strings, attr_ns_idx)?;
        let resource_id = resource_map.get(attr_name_idx as usize).copied();
        let attr_name = match strings.get(attr_name_idx as usize) {
            Some(s) if !s.is_empty() => s.clone(),
            _ => resource_id
                .and_then(known_android_attr_name)
                .map(String::from)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: format!(
                        "AXML attribute name string index {attr_name_idx} out of bounds (pool len {})",
                        strings.len()
                    ),
                })?,
        };
        let raw_value = resolve_optional_string(strings, raw_val_idx)?;
        let value = decode_typed_res_value(data_type, data, strings)?;

        attributes.push(AxmlAttribute {
            namespace: attr_namespace,
            name: attr_name,
            resource_id,
            raw_value,
            value,
        });
    }

    Ok(AxmlElement {
        namespace,
        name,
        line_number,
        attributes,
        children: Vec::new(),
    })
}

fn decode_typed_res_value(
    data_type: u8,
    data: u32,
    strings: &[String],
) -> Result<AxmlValue, FastlaneError> {
    match data_type {
        RES_VALUE_TYPE_NULL => Ok(AxmlValue::Null),
        RES_VALUE_TYPE_REFERENCE => Ok(AxmlValue::Reference(data)),
        RES_VALUE_TYPE_ATTRIBUTE => Ok(AxmlValue::Attribute(data)),
        RES_VALUE_TYPE_STRING => {
            let s = strings
                .get(data as usize)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: format!(
                        "AXML TYPE_STRING index {data} out of bounds (pool len {})",
                        strings.len()
                    ),
                })?;
            Ok(AxmlValue::String(s.clone()))
        }
        RES_VALUE_TYPE_FLOAT => Ok(AxmlValue::FloatBits(data)),
        RES_VALUE_TYPE_INT_DEC => Ok(AxmlValue::Int(data as i32)),
        RES_VALUE_TYPE_INT_HEX => Ok(AxmlValue::IntHex(data)),
        RES_VALUE_TYPE_INT_BOOLEAN => Ok(AxmlValue::Bool(data != 0)),
        other => Ok(AxmlValue::Raw {
            data_type: other,
            data,
        }),
    }
}

fn resolve_optional_string(strings: &[String], idx: u32) -> Result<Option<String>, FastlaneError> {
    if idx == u32::MAX {
        return Ok(None);
    }
    strings
        .get(idx as usize)
        .cloned()
        .map(Some)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!(
                "AXML string index {idx} out of bounds (pool len {})",
                strings.len()
            ),
        })
}

fn resolve_required_string(
    strings: &[String],
    idx: u32,
    field: &str,
) -> Result<String, FastlaneError> {
    if idx == u32::MAX {
        return Err(FastlaneError::ArchiveError {
            message: format!("AXML {field} has null string index"),
        });
    }
    strings
        .get(idx as usize)
        .cloned()
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!(
                "AXML {field} index {idx} out of bounds (pool len {})",
                strings.len()
            ),
        })
}

fn known_android_attr_name(res_id: u32) -> Option<&'static str> {
    match res_id {
        ANDROID_ATTR_LABEL => Some("label"),
        ANDROID_ATTR_NAME => Some("name"),
        ANDROID_ATTR_DEBUGGABLE => Some("debuggable"),
        ANDROID_ATTR_EXPORTED => Some("exported"),
        ANDROID_ATTR_MIN_SDK_VERSION => Some("minSdkVersion"),
        ANDROID_ATTR_VERSION_CODE => Some("versionCode"),
        ANDROID_ATTR_VERSION_NAME => Some("versionName"),
        ANDROID_ATTR_TARGET_SDK_VERSION => Some("targetSdkVersion"),
        ANDROID_ATTR_ALLOW_BACKUP => Some("allowBackup"),
        ANDROID_ATTR_USES_CLEARTEXT_TRAFFIC => Some("usesCleartextTraffic"),
        ANDROID_ATTR_COMPILE_SDK_VERSION => Some("compileSdkVersion"),
        _ => None,
    }
}

/// Extract structured `AndroidManifest.xml` fields (`package`, `versionCode`, `versionName`,
/// `minSdkVersion`, `targetSdkVersion`, `<uses-permission>`, `android:debuggable`, etc.)
/// directly from compiled Android binary AXML bytes.
pub fn parse_axml_manifest(bytes: &[u8]) -> Result<AxmlManifestInfo, FastlaneError> {
    let doc = parse_axml_document(bytes)?;
    let root = doc
        .root
        .as_ref()
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "AXML document has no root element".to_string(),
        })?;
    if root.name != "manifest" {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "AXML root element is '<{}>', expected '<manifest>'",
                root.name
            ),
        });
    }

    let mut package_name = None;
    let mut version_code = None;
    let mut version_name = None;
    let mut min_sdk_version = None;
    let mut target_sdk_version = None;
    let mut compile_sdk_version = None;
    let mut permissions_set = BTreeSet::new();
    let mut debuggable = None;
    let mut allow_backup = None;
    let mut uses_cleartext_traffic = None;
    let mut application_name = None;

    for attr in &root.attributes {
        if attr.name == "package" {
            if let Some(s) = attr.string_value() {
                package_name = Some(s.to_string());
            }
        } else if attr.name == "versionCode" || attr.resource_id == Some(ANDROID_ATTR_VERSION_CODE)
        {
            if let Some(v) = attr.int_value() {
                version_code = Some(v);
            }
        } else if attr.name == "versionName" || attr.resource_id == Some(ANDROID_ATTR_VERSION_NAME)
        {
            if let Some(s) = attr.string_value() {
                version_name = Some(s.to_string());
            }
        } else if attr.name == "compileSdkVersion"
            || attr.resource_id == Some(ANDROID_ATTR_COMPILE_SDK_VERSION)
        {
            if let Some(v) = attr.int_value() {
                compile_sdk_version = Some(v);
            }
        }
    }

    for child in &root.children {
        match child.name.as_str() {
            "uses-sdk" => {
                for attr in &child.attributes {
                    if attr.name == "minSdkVersion"
                        || attr.resource_id == Some(ANDROID_ATTR_MIN_SDK_VERSION)
                    {
                        if let Some(v) = attr.int_value() {
                            min_sdk_version = Some(v);
                        }
                    } else if attr.name == "targetSdkVersion"
                        || attr.resource_id == Some(ANDROID_ATTR_TARGET_SDK_VERSION)
                    {
                        if let Some(v) = attr.int_value() {
                            target_sdk_version = Some(v);
                        }
                    }
                }
            }
            "uses-permission" | "uses-permission-sdk-23" => {
                for attr in &child.attributes {
                    if attr.name == "name" || attr.resource_id == Some(ANDROID_ATTR_NAME) {
                        if let Some(perm) = attr.string_value() {
                            if !perm.is_empty() {
                                permissions_set.insert(perm.to_string());
                            }
                        }
                    }
                }
            }
            "application" => {
                for attr in &child.attributes {
                    if attr.name == "debuggable"
                        || attr.resource_id == Some(ANDROID_ATTR_DEBUGGABLE)
                    {
                        if let Some(b) = attr.bool_value() {
                            debuggable = Some(b);
                        }
                    } else if attr.name == "allowBackup"
                        || attr.resource_id == Some(ANDROID_ATTR_ALLOW_BACKUP)
                    {
                        if let Some(b) = attr.bool_value() {
                            allow_backup = Some(b);
                        }
                    } else if attr.name == "usesCleartextTraffic"
                        || attr.resource_id == Some(ANDROID_ATTR_USES_CLEARTEXT_TRAFFIC)
                    {
                        if let Some(b) = attr.bool_value() {
                            uses_cleartext_traffic = Some(b);
                        }
                    } else if attr.name == "name" || attr.resource_id == Some(ANDROID_ATTR_NAME) {
                        if let Some(s) = attr.string_value() {
                            application_name = Some(s.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(AxmlManifestInfo {
        string_pool_encoding: doc.string_pool_encoding,
        string_pool_len: doc.string_pool_len,
        resource_map_len: doc.resource_map.len(),
        package_name,
        version_code,
        version_name,
        min_sdk_version,
        target_sdk_version,
        compile_sdk_version,
        permissions: permissions_set.into_iter().collect(),
        debuggable,
        allow_backup,
        uses_cleartext_traffic,
        application_name,
    })
}

/// Evaluate release-readiness preflight checks on a parsed compiled Android AXML manifest.
///
/// Catches Play Store release blockers including `android:debuggable="true"`, missing package/version,
/// and warns on `targetSdkVersion < min_target_sdk` and `usesCleartextTraffic="true"`.
pub fn validate_axml_manifest_release(
    manifest: &AxmlManifestInfo,
    min_target_sdk: i64,
) -> AxmlReleasePreflightReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if manifest.debuggable == Some(true) {
        errors.push(AxmlPreflightIssue {
            severity: AxmlPreflightSeverity::Error,
            code: "android_manifest_debuggable_true".to_string(),
            message: "Release blocker: compiled AndroidManifest.xml sets android:debuggable=\"true\" on <application> — Google Play rejects debuggable APKs".to_string(),
        });
    }

    match manifest.package_name.as_deref() {
        Some(pkg) if !pkg.trim().is_empty() && pkg.contains('.') => {}
        Some(pkg) => {
            errors.push(AxmlPreflightIssue {
                severity: AxmlPreflightSeverity::Error,
                code: "android_manifest_invalid_package".to_string(),
                message: format!(
                    "AndroidManifest.xml package '{pkg}' is not a valid dot-separated application ID"
                ),
            });
        }
        None => {
            errors.push(AxmlPreflightIssue {
                severity: AxmlPreflightSeverity::Error,
                code: "android_manifest_missing_package".to_string(),
                message: "AndroidManifest.xml is missing required package attribute".to_string(),
            });
        }
    }

    match manifest.version_code {
        Some(vc) if vc > 0 => {}
        Some(vc) => {
            errors.push(AxmlPreflightIssue {
                severity: AxmlPreflightSeverity::Error,
                code: "android_manifest_invalid_version_code".to_string(),
                message: format!("AndroidManifest.xml android:versionCode must be > 0, got {vc}"),
            });
        }
        None => {
            errors.push(AxmlPreflightIssue {
                severity: AxmlPreflightSeverity::Error,
                code: "android_manifest_missing_version_code".to_string(),
                message: "AndroidManifest.xml is missing android:versionCode".to_string(),
            });
        }
    }

    if manifest
        .version_name
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        errors.push(AxmlPreflightIssue {
            severity: AxmlPreflightSeverity::Error,
            code: "android_manifest_missing_version_name".to_string(),
            message: "AndroidManifest.xml is missing android:versionName".to_string(),
        });
    }

    if let (Some(min_sdk), Some(target_sdk)) =
        (manifest.min_sdk_version, manifest.target_sdk_version)
    {
        if min_sdk > target_sdk {
            errors.push(AxmlPreflightIssue {
                severity: AxmlPreflightSeverity::Error,
                code: "android_manifest_min_exceeds_target_sdk".to_string(),
                message: format!(
                    "AndroidManifest.xml minSdkVersion ({min_sdk}) exceeds targetSdkVersion ({target_sdk})"
                ),
            });
        }
    }

    if let Some(target_sdk) = manifest.target_sdk_version {
        if target_sdk < min_target_sdk {
            warnings.push(AxmlPreflightIssue {
                severity: AxmlPreflightSeverity::Warning,
                code: "android_manifest_target_sdk_below_policy".to_string(),
                message: format!(
                    "AndroidManifest.xml targetSdkVersion={target_sdk} is below Google Play minimum policy targetSdk={min_target_sdk}"
                ),
            });
        }
    }

    if manifest.uses_cleartext_traffic == Some(true) {
        warnings.push(AxmlPreflightIssue {
            severity: AxmlPreflightSeverity::Warning,
            code: "android_manifest_cleartext_traffic".to_string(),
            message: "AndroidManifest.xml enables android:usesCleartextTraffic=\"true\" — disable cleartext HTTP for production builds".to_string(),
        });
    }

    AxmlReleasePreflightReport {
        release_ready: errors.is_empty(),
        manifest: manifest.clone(),
        errors,
        warnings,
    }
}

/// Open a `.apk` archive from raw bytes, extract its compiled binary `AndroidManifest.xml`,
/// parse it via the AXML parser, and run release-blocker preflight validation.
pub fn inspect_apk_axml_bytes(
    apk_bytes: &[u8],
    limits: ZipLimits,
    min_target_sdk: i64,
) -> Result<AxmlReleasePreflightReport, FastlaneError> {
    let zip = SafeZipArchive::open(apk_bytes, limits)?;
    let manifest_bytes = zip.read_entry("AndroidManifest.xml")?;
    let info = parse_axml_manifest(&manifest_bytes)?;
    Ok(validate_axml_manifest_release(&info, min_target_sdk))
}

// ---------------------------------------------------------------------------
// Real Binary AXML Encoder (UTF-8 & UTF-16LE String Pools + Resource Map)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AxmlManifestSpec {
    pub package_name: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub min_sdk_version: Option<i64>,
    pub target_sdk_version: Option<i64>,
    #[serde(default)]
    pub compile_sdk_version: Option<i64>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub debuggable: Option<bool>,
    #[serde(default)]
    pub allow_backup: Option<bool>,
    #[serde(default)]
    pub uses_cleartext_traffic: Option<bool>,
    #[serde(default)]
    pub application_name: Option<String>,
}

struct AxmlEncodedAttr {
    ns_idx: u32,
    name_idx: u32,
    raw_val_idx: u32,
    data_type: u8,
    data: u32,
}

/// Encode a complete, spec-compliant compiled Android Binary XML (`AXML`, `0x0003`)
/// `AndroidManifest.xml` supporting BOTH UTF-8 and UTF-16LE string pools, `RES_XML_RESOURCE_MAP_TYPE`,
/// namespace chunks, `<uses-sdk>`, `<uses-permission>`, and `<application>` attributes.
pub fn encode_axml_manifest(spec: &AxmlManifestSpec, encoding: AxmlStringPoolEncoding) -> Vec<u8> {
    // Pool indices 0..N correspond 1:1 with `resource_map` entries for android:* attribute names
    let mut pool: Vec<String> = Vec::new();
    let mut resource_map: Vec<u32> = Vec::new();

    let mut intern_res_attr = |name: &str, res_id: u32| -> u32 {
        let idx = pool.len() as u32;
        pool.push(name.to_string());
        resource_map.push(res_id);
        idx
    };

    let idx_version_code = intern_res_attr("versionCode", ANDROID_ATTR_VERSION_CODE);
    let idx_version_name = intern_res_attr("versionName", ANDROID_ATTR_VERSION_NAME);
    let idx_min_sdk = intern_res_attr("minSdkVersion", ANDROID_ATTR_MIN_SDK_VERSION);
    let idx_target_sdk = intern_res_attr("targetSdkVersion", ANDROID_ATTR_TARGET_SDK_VERSION);
    let idx_compile_sdk = intern_res_attr("compileSdkVersion", ANDROID_ATTR_COMPILE_SDK_VERSION);
    let idx_name = intern_res_attr("name", ANDROID_ATTR_NAME);
    let idx_debuggable = intern_res_attr("debuggable", ANDROID_ATTR_DEBUGGABLE);
    let idx_allow_backup = intern_res_attr("allowBackup", ANDROID_ATTR_ALLOW_BACKUP);
    let idx_cleartext =
        intern_res_attr("usesCleartextTraffic", ANDROID_ATTR_USES_CLEARTEXT_TRAFFIC);

    let mut intern = |s: &str| -> u32 {
        if let Some(pos) = pool.iter().position(|x| x == s) {
            return pos as u32;
        }
        let idx = pool.len() as u32;
        pool.push(s.to_string());
        idx
    };

    let idx_android_prefix = intern("android");
    let idx_android_uri = intern(ANDROID_NAMESPACE_URI);
    let idx_manifest = intern("manifest");
    let idx_package = intern("package");
    let idx_uses_sdk = intern("uses-sdk");
    let idx_uses_perm = intern("uses-permission");
    let idx_application = intern("application");

    let mut manifest_attrs = Vec::new();
    if let Some(ref pkg) = spec.package_name {
        let val_idx = intern(pkg);
        manifest_attrs.push(AxmlEncodedAttr {
            ns_idx: u32::MAX,
            name_idx: idx_package,
            raw_val_idx: val_idx,
            data_type: RES_VALUE_TYPE_STRING,
            data: val_idx,
        });
    }
    if let Some(vc) = spec.version_code {
        manifest_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_version_code,
            raw_val_idx: u32::MAX,
            data_type: RES_VALUE_TYPE_INT_DEC,
            data: vc as i32 as u32,
        });
    }
    if let Some(ref vn) = spec.version_name {
        let val_idx = intern(vn);
        manifest_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_version_name,
            raw_val_idx: val_idx,
            data_type: RES_VALUE_TYPE_STRING,
            data: val_idx,
        });
    }
    if let Some(csdk) = spec.compile_sdk_version {
        manifest_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_compile_sdk,
            raw_val_idx: u32::MAX,
            data_type: RES_VALUE_TYPE_INT_DEC,
            data: csdk as i32 as u32,
        });
    }

    let mut sdk_attrs = Vec::new();
    if let Some(min_sdk) = spec.min_sdk_version {
        sdk_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_min_sdk,
            raw_val_idx: u32::MAX,
            data_type: RES_VALUE_TYPE_INT_DEC,
            data: min_sdk as i32 as u32,
        });
    }
    if let Some(target_sdk) = spec.target_sdk_version {
        sdk_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_target_sdk,
            raw_val_idx: u32::MAX,
            data_type: RES_VALUE_TYPE_INT_DEC,
            data: target_sdk as i32 as u32,
        });
    }

    let mut perm_chunks = Vec::new();
    for (i, perm) in spec.permissions.iter().enumerate() {
        let val_idx = intern(perm);
        let attrs = vec![AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_name,
            raw_val_idx: val_idx,
            data_type: RES_VALUE_TYPE_STRING,
            data: val_idx,
        }];
        let line = 10 + i as u32;
        perm_chunks.extend_from_slice(&encode_start_element(idx_uses_perm, line, &attrs));
        perm_chunks.extend_from_slice(&encode_end_element(idx_uses_perm, line));
    }

    let mut app_attrs = Vec::new();
    if let Some(ref app_name) = spec.application_name {
        let val_idx = intern(app_name);
        app_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_name,
            raw_val_idx: val_idx,
            data_type: RES_VALUE_TYPE_STRING,
            data: val_idx,
        });
    }
    if let Some(dbg) = spec.debuggable {
        app_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_debuggable,
            raw_val_idx: u32::MAX,
            data_type: RES_VALUE_TYPE_INT_BOOLEAN,
            data: if dbg { u32::MAX } else { 0 },
        });
    }
    if let Some(backup) = spec.allow_backup {
        app_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_allow_backup,
            raw_val_idx: u32::MAX,
            data_type: RES_VALUE_TYPE_INT_BOOLEAN,
            data: if backup { u32::MAX } else { 0 },
        });
    }
    if let Some(cleartext) = spec.uses_cleartext_traffic {
        app_attrs.push(AxmlEncodedAttr {
            ns_idx: idx_android_uri,
            name_idx: idx_cleartext,
            raw_val_idx: u32::MAX,
            data_type: RES_VALUE_TYPE_INT_BOOLEAN,
            data: if cleartext { u32::MAX } else { 0 },
        });
    }

    let pool_chunk = encode_string_pool(&pool, encoding);
    let res_map_chunk = encode_resource_map(&resource_map);

    let mut body = Vec::new();
    body.extend_from_slice(&pool_chunk);
    body.extend_from_slice(&res_map_chunk);
    body.extend_from_slice(&encode_namespace(
        RES_XML_START_NAMESPACE_TYPE,
        idx_android_prefix,
        idx_android_uri,
        1,
    ));
    body.extend_from_slice(&encode_start_element(idx_manifest, 2, &manifest_attrs));
    if !sdk_attrs.is_empty() {
        body.extend_from_slice(&encode_start_element(idx_uses_sdk, 5, &sdk_attrs));
        body.extend_from_slice(&encode_end_element(idx_uses_sdk, 5));
    }
    body.extend_from_slice(&perm_chunks);
    if !app_attrs.is_empty() {
        body.extend_from_slice(&encode_start_element(idx_application, 20, &app_attrs));
        body.extend_from_slice(&encode_end_element(idx_application, 20));
    }
    body.extend_from_slice(&encode_end_element(idx_manifest, 30));
    body.extend_from_slice(&encode_namespace(
        RES_XML_END_NAMESPACE_TYPE,
        idx_android_prefix,
        idx_android_uri,
        30,
    ));

    let total_size = 8 + body.len();
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&(total_size as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn encode_string_pool(pool: &[String], encoding: AxmlStringPoolEncoding) -> Vec<u8> {
    let mut str_data = Vec::new();
    let mut offsets = Vec::with_capacity(pool.len());

    for s in pool {
        offsets.push(str_data.len() as u32);
        match encoding {
            AxmlStringPoolEncoding::Utf8 => {
                let utf16_len: usize = s.encode_utf16().count();
                let byte_len = s.len();
                write_axml_utf8_len(utf16_len, &mut str_data);
                write_axml_utf8_len(byte_len, &mut str_data);
                str_data.extend_from_slice(s.as_bytes());
                str_data.push(0);
            }
            AxmlStringPoolEncoding::Utf16Le => {
                let units: Vec<u16> = s.encode_utf16().collect();
                write_axml_utf16_len(units.len(), &mut str_data);
                for u in units {
                    str_data.extend_from_slice(&u.to_le_bytes());
                }
                str_data.extend_from_slice(&0u16.to_le_bytes());
            }
        }
    }
    while !str_data.len().is_multiple_of(4) {
        str_data.push(0);
    }

    let strings_start = 28 + offsets.len() * 4;
    let chunk_size = strings_start + str_data.len();
    let flags = match encoding {
        AxmlStringPoolEncoding::Utf8 => AXML_STRING_POOL_UTF8_FLAG,
        AxmlStringPoolEncoding::Utf16Le => 0,
    };

    let mut out = Vec::with_capacity(chunk_size);
    out.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
    out.extend_from_slice(&28u16.to_le_bytes());
    out.extend_from_slice(&(chunk_size as u32).to_le_bytes());
    out.extend_from_slice(&(pool.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // style_count
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(strings_start as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&str_data);
    out
}

fn encode_resource_map(ids: &[u32]) -> Vec<u8> {
    let chunk_size = 8 + ids.len() * 4;
    let mut out = Vec::with_capacity(chunk_size);
    out.extend_from_slice(&RES_XML_RESOURCE_MAP_TYPE.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&(chunk_size as u32).to_le_bytes());
    for id in ids {
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

fn encode_namespace(chunk_type: u16, prefix_idx: u32, uri_idx: u32, line: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&chunk_type.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&24u32.to_le_bytes());
    out.extend_from_slice(&line.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
    out.extend_from_slice(&prefix_idx.to_le_bytes());
    out.extend_from_slice(&uri_idx.to_le_bytes());
    out
}

fn encode_start_element(name_idx: u32, line: u32, attrs: &[AxmlEncodedAttr]) -> Vec<u8> {
    let chunk_size = 16 + 20 + attrs.len() * 20;
    let mut out = Vec::with_capacity(chunk_size);
    out.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&(chunk_size as u32).to_le_bytes());
    out.extend_from_slice(&line.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
    out.extend_from_slice(&name_idx.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // attr_start
    out.extend_from_slice(&20u16.to_le_bytes()); // attr_size
    out.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // id_index
    out.extend_from_slice(&0u16.to_le_bytes()); // class_index
    out.extend_from_slice(&0u16.to_le_bytes()); // style_index
    for attr in attrs {
        out.extend_from_slice(&attr.ns_idx.to_le_bytes());
        out.extend_from_slice(&attr.name_idx.to_le_bytes());
        out.extend_from_slice(&attr.raw_val_idx.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes()); // Res_value size
        out.push(0); // res0
        out.push(attr.data_type);
        out.extend_from_slice(&attr.data.to_le_bytes());
    }
    out
}

fn encode_end_element(name_idx: u32, line: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&24u32.to_le_bytes());
    out.extend_from_slice(&line.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
    out.extend_from_slice(&name_idx.to_le_bytes());
    out
}

fn write_axml_utf8_len(len: usize, out: &mut Vec<u8>) {
    if len <= 0x7f {
        out.push(len as u8);
    } else {
        out.push(((len >> 8) as u8) | 0x80);
        out.push((len & 0xff) as u8);
    }
}

fn write_axml_utf16_len(len: usize, out: &mut Vec<u8>) {
    if len <= 0x7fff {
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        let hi = (((len >> 16) as u16) & 0x7fff) | 0x8000;
        let lo = (len & 0xffff) as u16;
        out.extend_from_slice(&hi.to_le_bytes());
        out.extend_from_slice(&lo.to_le_bytes());
    }
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Result<u16, FastlaneError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("AXML u16 offset overflow at {offset}"),
        })?;
    let s = bytes
        .get(offset..end)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading AXML le u16 at {offset}"),
        })?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(s);
    Ok(u16::from_le_bytes(arr))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Result<u32, FastlaneError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("AXML u32 offset overflow at {offset}"),
        })?;
    let s = bytes
        .get(offset..end)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading AXML le u32 at {offset}"),
        })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(s);
    Ok(u32::from_le_bytes(arr))
}

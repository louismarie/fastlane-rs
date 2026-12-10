//! Pure-Rust, zero-dependency Protobuf wire-format decoder & encoder tailored for
//! Android App Bundle (`.aab`) binary inspection:
//!
//! - Complete Protobuf wire-format support:
//!   - `WireType::Varint` (0) — `int32`, `int64`, `uint32`, `uint64`, `sint32`/`sint64` (zigzag), `bool`, `enum`
//!   - `WireType::Fixed64` (1) — `fixed64`, `sfixed64`, `double`
//!   - `WireType::LengthDelimited` (2) — `string`, `bytes`, embedded messages, packed repeated scalars
//!   - `WireType::Fixed32` (5) — `fixed32`, `sfixed32`, `float`
//!   - Strictly rejects deprecated groups (3, 4), invalid wire types (6, 7), field number 0,
//!     11+ byte varints, OOB lengths, excessive field counts, and recursion depth > `MAX_PROTO_DEPTH`.
//! - Real `aapt.pb.XmlNode` (`base/manifest/AndroidManifest.xml`) decoder & encoder:
//!   - Extracts `package`, `versionCode`, `versionName`, `minSdkVersion`, `targetSdkVersion`,
//!     `compileSdkVersion`, `debuggable`, `allowBackup`, `usesCleartextTraffic`, `<uses-permission>`,
//!     `<application android:name>`, and components (`activity`, `service`, `receiver`, `provider`)
//!     with `android:exported` & `<intent-filter>` detection.
//! - Real `android.bundle.BundleConfig` (`BundleConfig.pb`) decoder & encoder:
//!   - Extracts `bundletool.version`, `optimizations.splits_config.split_dimension` (ABI,
//!     SCREEN_DENSITY, LANGUAGE, TEXTURE_COMPRESSION_FORMAT, DEVICE_TIER, COUNTRY_SET with
//!     `negate` & `suffix_stripping`), `uncompress_native_libraries`, `uncompress_dex_files`,
//!     `compression.uncompressed_glob`, `install_time_asset_module_default_compression`,
//!     and `bundle_type` (`REGULAR` vs `ASSET_ONLY`).

use crate::axml::{
    ANDROID_ATTR_ALLOW_BACKUP, ANDROID_ATTR_COMPILE_SDK_VERSION, ANDROID_ATTR_DEBUGGABLE,
    ANDROID_ATTR_EXPORTED, ANDROID_ATTR_MIN_SDK_VERSION, ANDROID_ATTR_NAME,
    ANDROID_ATTR_TARGET_SDK_VERSION, ANDROID_ATTR_USES_CLEARTEXT_TRAFFIC,
    ANDROID_ATTR_VERSION_CODE, ANDROID_ATTR_VERSION_NAME,
};
use crate::crypto::{hex_encode, sha256};
use crate::error::FastlaneError;
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Maximum nested submessage recursion depth before aborting.
pub const MAX_PROTO_DEPTH: usize = 32;
/// Maximum number of fields decoded in a single message to prevent CPU-amplification bombs.
pub const MAX_PROTO_FIELDS: usize = 16_384;
/// Maximum bytes in a valid 64-bit base-128 varint.
pub const MAX_VARINT_BYTES: usize = 10;

/// Protobuf wire types defined by the Protobuf encoding specification.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
}

impl WireType {
    pub fn from_u8(raw: u8) -> Result<Self, FastlaneError> {
        match raw {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            5 => Ok(Self::Fixed32),
            other => Err(FastlaneError::ArchiveError {
                message: format!("unsupported protobuf wire type {other}"),
            }),
        }
    }
}

/// Decoded wire-level field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoValue<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

/// Decoded wire-level field `(field_number, value)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoField<'a> {
    pub field_number: u32,
    pub wire_type: WireType,
    pub value: ProtoValue<'a>,
}

/// Decode a Protobuf zigzag-encoded 32-bit signed integer (`sint32`).
pub fn decode_zigzag32(v: u32) -> i32 {
    ((v >> 1) as i32) ^ -((v & 1) as i32)
}

/// Encode a 32-bit signed integer with Protobuf zigzag encoding (`sint32`).
pub fn encode_zigzag32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

/// Decode a Protobuf zigzag-encoded 64-bit signed integer (`sint64`).
pub fn decode_zigzag64(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

/// Encode a 64-bit signed integer with Protobuf zigzag encoding (`sint64`).
pub fn encode_zigzag64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

/// Zero-copy, bounds-checked Protobuf wire-format cursor with depth & field-count limits.
#[derive(Debug, Clone)]
pub struct ProtoDecoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    fields_read: usize,
}

impl<'a> ProtoDecoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            depth: 0,
            fields_read: 0,
        }
    }

    pub fn with_depth(bytes: &'a [u8], depth: usize) -> Result<Self, FastlaneError> {
        if depth >= MAX_PROTO_DEPTH {
            return Err(FastlaneError::ArchiveError {
                message: format!("protobuf maximum recursion depth ({MAX_PROTO_DEPTH}) exceeded"),
            });
        }
        Ok(Self {
            bytes,
            pos: 0,
            depth,
            fields_read: 0,
        })
    }

    pub fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Create a nested submessage decoder at `depth + 1`.
    pub fn sub_decoder(&self, payload: &'a [u8]) -> Result<ProtoDecoder<'a>, FastlaneError> {
        ProtoDecoder::with_depth(payload, self.depth + 1)
    }

    /// Read a base-128 varint (at most 10 bytes, rejecting overlong or truncated sequences).
    pub fn read_varint(&mut self) -> Result<u64, FastlaneError> {
        let mut result = 0u64;
        let mut shift = 0u32;
        for i in 0..MAX_VARINT_BYTES {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "unexpected EOF reading protobuf varint".to_string(),
                })?;
            self.pos += 1;
            // On the 10th byte, only bit 0 is valid for a 64-bit unsigned integer.
            if i == MAX_VARINT_BYTES - 1 && (b & 0xfe) != 0 {
                return Err(FastlaneError::ArchiveError {
                    message: "protobuf varint overflows 64 bits".to_string(),
                });
            }
            result |= ((b & 0x7f) as u64) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(FastlaneError::ArchiveError {
            message: "protobuf varint exceeded 10 bytes".to_string(),
        })
    }

    /// Read a 32-bit little-endian fixed value.
    pub fn read_fixed32(&mut self) -> Result<u32, FastlaneError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "protobuf fixed32 offset overflow".to_string(),
            })?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "protobuf fixed32 truncated".to_string(),
            })?;
        self.pos = end;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(slice);
        Ok(u32::from_le_bytes(arr))
    }

    /// Read a 64-bit little-endian fixed value.
    pub fn read_fixed64(&mut self) -> Result<u64, FastlaneError> {
        let end = self
            .pos
            .checked_add(8)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "protobuf fixed64 offset overflow".to_string(),
            })?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "protobuf fixed64 truncated".to_string(),
            })?;
        self.pos = end;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(slice);
        Ok(u64::from_le_bytes(arr))
    }

    /// Read a length-delimited byte slice.
    pub fn read_bytes(&mut self) -> Result<&'a [u8], FastlaneError> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64).map_err(|_| FastlaneError::ArchiveError {
            message: format!("protobuf length-delimited size {len_u64} overflows usize"),
        })?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "protobuf length-delimited field overflow".to_string(),
            })?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: format!(
                    "protobuf length-delimited field out of bounds (need {len} bytes, {} remaining)",
                    self.remaining()
                ),
            })?;
        self.pos = end;
        Ok(slice)
    }

    /// Read a field key `(field_number, wire_type)`.
    pub fn read_key(&mut self) -> Result<(u32, WireType), FastlaneError> {
        self.fields_read += 1;
        if self.fields_read > MAX_PROTO_FIELDS {
            return Err(FastlaneError::ArchiveError {
                message: format!("protobuf message exceeded max field count ({MAX_PROTO_FIELDS})"),
            });
        }
        let key = self.read_varint()?;
        let wire_type = WireType::from_u8((key & 0x07) as u8)?;
        let field_num_u64 = key >> 3;
        if field_num_u64 == 0 || field_num_u64 > u32::MAX as u64 {
            return Err(FastlaneError::ArchiveError {
                message: format!("invalid protobuf field number {field_num_u64}"),
            });
        }
        Ok((field_num_u64 as u32, wire_type))
    }

    /// Read the next wire field completely.
    pub fn read_field(&mut self) -> Result<Option<ProtoField<'a>>, FastlaneError> {
        if self.is_eof() {
            return Ok(None);
        }
        let (field_number, wire_type) = self.read_key()?;
        let value = match wire_type {
            WireType::Varint => ProtoValue::Varint(self.read_varint()?),
            WireType::Fixed64 => ProtoValue::Fixed64(self.read_fixed64()?),
            WireType::LengthDelimited => ProtoValue::Bytes(self.read_bytes()?),
            WireType::Fixed32 => ProtoValue::Fixed32(self.read_fixed32()?),
        };
        Ok(Some(ProtoField {
            field_number,
            wire_type,
            value,
        }))
    }

    /// Decode a packed repeated varint buffer into a `Vec<u64>`.
    pub fn decode_packed_varints(payload: &[u8]) -> Result<Vec<u64>, FastlaneError> {
        let mut dec = ProtoDecoder::new(payload);
        let mut out = Vec::new();
        while !dec.is_eof() {
            if out.len() >= MAX_PROTO_FIELDS {
                return Err(FastlaneError::ArchiveError {
                    message: "packed varint array exceeded maximum element limit".to_string(),
                });
            }
            out.push(dec.read_varint()?);
        }
        Ok(out)
    }
}

/// Deterministic pure-Rust Protobuf wire-format encoder.
#[derive(Debug, Default, Clone)]
pub struct ProtoEncoder {
    buf: Vec<u8>,
}

impl ProtoEncoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_varint(&mut self, mut v: u64) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
                self.buf.push(byte);
            } else {
                self.buf.push(byte);
                break;
            }
        }
    }

    pub fn write_key(&mut self, field_number: u32, wire_type: WireType) {
        self.write_varint(((field_number as u64) << 3) | (wire_type as u64));
    }

    pub fn write_varint_field(&mut self, field_number: u32, value: u64) {
        self.write_key(field_number, WireType::Varint);
        self.write_varint(value);
    }

    pub fn write_bool_field(&mut self, field_number: u32, value: bool) {
        self.write_varint_field(field_number, u64::from(value));
    }

    pub fn write_sint32_field(&mut self, field_number: u32, value: i32) {
        self.write_varint_field(field_number, u64::from(encode_zigzag32(value)));
    }

    pub fn write_sint64_field(&mut self, field_number: u32, value: i64) {
        self.write_varint_field(field_number, encode_zigzag64(value));
    }

    pub fn write_fixed32_field(&mut self, field_number: u32, value: u32) {
        self.write_key(field_number, WireType::Fixed32);
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_fixed64_field(&mut self, field_number: u32, value: u64) {
        self.write_key(field_number, WireType::Fixed64);
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub fn write_bytes_field(&mut self, field_number: u32, payload: &[u8]) {
        self.write_key(field_number, WireType::LengthDelimited);
        self.write_varint(payload.len() as u64);
        self.buf.extend_from_slice(payload);
    }

    pub fn write_string_field(&mut self, field_number: u32, text: &str) {
        self.write_bytes_field(field_number, text.as_bytes());
    }

    pub fn write_packed_varints(&mut self, field_number: u32, values: &[u64]) {
        let mut inner = ProtoEncoder::new();
        for &v in values {
            inner.write_varint(v);
        }
        self.write_bytes_field(field_number, inner.as_bytes());
    }

    pub fn write_submessage<F>(&mut self, field_number: u32, build: F)
    where
        F: FnOnce(&mut ProtoEncoder),
    {
        let mut child = ProtoEncoder::new();
        build(&mut child);
        self.write_bytes_field(field_number, child.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// aapt.pb.XmlNode / XmlElement / XmlAttribute Decoder & Encoder
// ---------------------------------------------------------------------------

/// Decoded typed value from `aapt.pb.XmlAttribute` (`value` string + `compiled_item`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AaptXmlValue {
    String { value: String },
    Int { value: i64 },
    Bool { value: bool },
    FloatBits { bits: u32 },
    Reference { id: u32 },
    Null,
}

/// Decoded `aapt.pb.XmlAttribute`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AaptXmlAttribute {
    pub namespace_uri: String,
    pub name: String,
    pub raw_value: String,
    pub resource_id: u32,
    pub compiled_value: Option<AaptXmlValue>,
}

impl AaptXmlAttribute {
    pub fn as_str(&self) -> Option<&str> {
        if let Some(AaptXmlValue::String { ref value }) = self.compiled_value {
            if !value.is_empty() {
                return Some(value.as_str());
            }
        }
        if !self.raw_value.is_empty() {
            Some(self.raw_value.as_str())
        } else {
            None
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match &self.compiled_value {
            Some(AaptXmlValue::Int { value }) => Some(*value),
            Some(AaptXmlValue::Bool { value }) => Some(i64::from(*value)),
            Some(AaptXmlValue::String { value }) => parse_android_int(value),
            _ => parse_android_int(&self.raw_value),
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match &self.compiled_value {
            Some(AaptXmlValue::Bool { value }) => Some(*value),
            Some(AaptXmlValue::Int { value }) => Some(*value != 0),
            Some(AaptXmlValue::String { value }) => parse_android_bool(value),
            _ => parse_android_bool(&self.raw_value),
        }
    }
}

fn parse_android_int(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<i64>().ok()
    }
}

fn parse_android_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Decoded `aapt.pb.XmlElement` node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AaptXmlElement {
    pub namespace_uri: String,
    pub name: String,
    pub attributes: Vec<AaptXmlAttribute>,
    pub children: Vec<AaptXmlElement>,
}

/// Decoded Android component (`activity`, `service`, `receiver`, `provider`) from protobuf manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AabManifestComponent {
    pub kind: String,
    pub name: Option<String>,
    pub exported: Option<bool>,
    pub has_intent_filter: bool,
}

/// Structured manifest information decoded from an AAB's protobuf `base/manifest/AndroidManifest.xml`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AabManifestInfo {
    pub package_name: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub min_sdk_version: Option<i64>,
    pub target_sdk_version: Option<i64>,
    pub compile_sdk_version: Option<i64>,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub application_name: Option<String>,
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<AabManifestComponent>,
}

/// Specification for encoding a real `aapt.pb.XmlNode` protobuf `AndroidManifest.xml`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AabManifestSpec {
    pub package_name: Option<String>,
    pub version_code: Option<i64>,
    pub version_name: Option<String>,
    pub min_sdk_version: Option<i64>,
    pub target_sdk_version: Option<i64>,
    pub compile_sdk_version: Option<i64>,
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub application_name: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub components: Vec<AabManifestComponent>,
}

/// Decode a raw `aapt.pb.XmlNode` protobuf buffer into its structured XML element tree.
pub fn parse_aapt_xml_node(bytes: &[u8]) -> Result<AaptXmlElement, FastlaneError> {
    if bytes.is_empty() {
        return Err(FastlaneError::ArchiveError {
            message: "empty protobuf AndroidManifest.xml".to_string(),
        });
    }
    let dec = ProtoDecoder::new(bytes);
    decode_xml_node(dec)?.ok_or_else(|| FastlaneError::ArchiveError {
        message: "protobuf XmlNode contained no root XmlElement".to_string(),
    })
}

fn decode_xml_node(mut dec: ProtoDecoder<'_>) -> Result<Option<AaptXmlElement>, FastlaneError> {
    let mut root = None;
    while let Some(field) = dec.read_field()? {
        if field.field_number == 1 {
            if let ProtoValue::Bytes(elem_bytes) = field.value {
                let sub = dec.sub_decoder(elem_bytes)?;
                root = Some(decode_xml_element(sub)?);
            }
        }
    }
    Ok(root)
}

fn decode_xml_element(mut dec: ProtoDecoder<'_>) -> Result<AaptXmlElement, FastlaneError> {
    let mut namespace_uri = String::new();
    let mut name = String::new();
    let mut attributes = Vec::new();
    let mut children = Vec::new();

    while let Some(field) = dec.read_field()? {
        match (field.field_number, field.value) {
            (2, ProtoValue::Bytes(b)) => {
                namespace_uri = String::from_utf8_lossy(b).to_string();
            }
            (3, ProtoValue::Bytes(b)) => {
                name = String::from_utf8_lossy(b).to_string();
            }
            (4, ProtoValue::Bytes(b)) => {
                let sub = dec.sub_decoder(b)?;
                attributes.push(decode_xml_attribute(sub)?);
            }
            (5, ProtoValue::Bytes(b)) => {
                let sub = dec.sub_decoder(b)?;
                if let Some(child_elem) = decode_xml_node(sub)? {
                    children.push(child_elem);
                }
            }
            _ => {}
        }
    }

    Ok(AaptXmlElement {
        namespace_uri,
        name,
        attributes,
        children,
    })
}

fn decode_xml_attribute(mut dec: ProtoDecoder<'_>) -> Result<AaptXmlAttribute, FastlaneError> {
    let mut namespace_uri = String::new();
    let mut name = String::new();
    let mut raw_value = String::new();
    let mut resource_id = 0u32;
    let mut compiled_value = None;

    while let Some(field) = dec.read_field()? {
        match (field.field_number, field.value) {
            (1, ProtoValue::Bytes(b)) => {
                namespace_uri = String::from_utf8_lossy(b).to_string();
            }
            (2, ProtoValue::Bytes(b)) => {
                name = String::from_utf8_lossy(b).to_string();
            }
            (3, ProtoValue::Bytes(b)) => {
                raw_value = String::from_utf8_lossy(b).to_string();
            }
            (5, ProtoValue::Varint(v)) => {
                resource_id = v as u32;
            }
            (6, ProtoValue::Bytes(b)) => {
                let sub = dec.sub_decoder(b)?;
                compiled_value = decode_aapt_item(sub)?;
            }
            _ => {}
        }
    }

    Ok(AaptXmlAttribute {
        namespace_uri,
        name,
        raw_value,
        resource_id,
        compiled_value,
    })
}

fn decode_aapt_item(mut dec: ProtoDecoder<'_>) -> Result<Option<AaptXmlValue>, FastlaneError> {
    let mut value = None;
    while let Some(field) = dec.read_field()? {
        match (field.field_number, field.value) {
            // Reference { uint32 id = 2; }
            (1, ProtoValue::Bytes(b)) => {
                let mut sub = dec.sub_decoder(b)?;
                while let Some(rf) = sub.read_field()? {
                    if rf.field_number == 2 {
                        if let ProtoValue::Varint(id) = rf.value {
                            value = Some(AaptXmlValue::Reference { id: id as u32 });
                        }
                    }
                }
            }
            // String (2), RawString (3), StyledString (4): field 1 = string value
            (2..=4, ProtoValue::Bytes(b)) => {
                let mut sub = dec.sub_decoder(b)?;
                while let Some(sf) = sub.read_field()? {
                    if sf.field_number == 1 {
                        if let ProtoValue::Bytes(sb) = sf.value {
                            value = Some(AaptXmlValue::String {
                                value: String::from_utf8_lossy(sb).to_string(),
                            });
                        }
                    }
                }
            }
            // Primitive (7):
            //  1 = NullType, 2 = EmptyType, 3 = float_value (fixed32),
            //  4 = dimension_value (uint32), 5 = fraction_value (uint32),
            //  6 = int_decimal_value (int32), 7 = int_hexadecimal_value (uint32),
            //  8 = boolean_value (bool), 9..=12 = color_* (uint32)
            (7, ProtoValue::Bytes(b)) => {
                let mut sub = dec.sub_decoder(b)?;
                while let Some(pf) = sub.read_field()? {
                    match (pf.field_number, pf.value) {
                        (1 | 2, _) => {
                            value = Some(AaptXmlValue::Null);
                        }
                        (3, ProtoValue::Fixed32(bits)) => {
                            value = Some(AaptXmlValue::FloatBits { bits });
                        }
                        (6, ProtoValue::Varint(v)) => {
                            value = Some(AaptXmlValue::Int {
                                value: (v as i32) as i64,
                            });
                        }
                        (7 | 4 | 5 | 9..=12, ProtoValue::Varint(v)) => {
                            value = Some(AaptXmlValue::Int { value: v as i64 });
                        }
                        (8, ProtoValue::Varint(v)) => {
                            value = Some(AaptXmlValue::Bool { value: v != 0 });
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(value)
}

/// Parse an AAPT2 protobuf `AndroidManifest.xml` into structured `AabManifestInfo`.
pub fn parse_aapt_manifest(bytes: &[u8]) -> Result<AabManifestInfo, FastlaneError> {
    let root = parse_aapt_xml_node(bytes)?;
    let mut info = AabManifestInfo::default();
    let mut perms = BTreeSet::new();

    extract_manifest_from_element(&root, &mut info, &mut perms);
    info.permissions = perms.into_iter().collect();

    if info.package_name.is_none()
        && info.version_code.is_none()
        && info.version_name.is_none()
        && info.min_sdk_version.is_none()
        && info.target_sdk_version.is_none()
        && info.permissions.is_empty()
        && info.debuggable.is_none()
    {
        return Err(FastlaneError::ArchiveError {
            message: "protobuf AndroidManifest.xml contained no manifest attributes".to_string(),
        });
    }

    Ok(info)
}

fn match_attr(attr: &AaptXmlAttribute, expected_name: &str, expected_res_id: u32) -> bool {
    attr.name == expected_name || (expected_res_id != 0 && attr.resource_id == expected_res_id)
}

fn extract_manifest_from_element(
    elem: &AaptXmlElement,
    info: &mut AabManifestInfo,
    perms: &mut BTreeSet<String>,
) {
    match elem.name.as_str() {
        "manifest" => {
            for attr in &elem.attributes {
                if attr.name == "package" {
                    if let Some(s) = attr.as_str() {
                        info.package_name = Some(s.to_string());
                    }
                } else if match_attr(attr, "versionCode", ANDROID_ATTR_VERSION_CODE) {
                    if let Some(n) = attr.as_int() {
                        info.version_code = Some(n);
                    }
                } else if match_attr(attr, "versionName", ANDROID_ATTR_VERSION_NAME) {
                    if let Some(s) = attr.as_str() {
                        info.version_name = Some(s.to_string());
                    }
                } else if match_attr(attr, "compileSdkVersion", ANDROID_ATTR_COMPILE_SDK_VERSION) {
                    if let Some(n) = attr.as_int() {
                        info.compile_sdk_version = Some(n);
                    }
                }
            }
        }
        "uses-sdk" => {
            for attr in &elem.attributes {
                if match_attr(attr, "minSdkVersion", ANDROID_ATTR_MIN_SDK_VERSION) {
                    if let Some(n) = attr.as_int() {
                        info.min_sdk_version = Some(n);
                    }
                } else if match_attr(attr, "targetSdkVersion", ANDROID_ATTR_TARGET_SDK_VERSION) {
                    if let Some(n) = attr.as_int() {
                        info.target_sdk_version = Some(n);
                    }
                }
            }
        }
        "uses-permission" | "uses-permission-sdk-23" => {
            for attr in &elem.attributes {
                if match_attr(attr, "name", ANDROID_ATTR_NAME) {
                    if let Some(s) = attr.as_str() {
                        perms.insert(s.to_string());
                    }
                }
            }
        }
        "application" => {
            for attr in &elem.attributes {
                if match_attr(attr, "debuggable", ANDROID_ATTR_DEBUGGABLE) {
                    if let Some(b) = attr.as_bool() {
                        info.debuggable = Some(b);
                    }
                } else if match_attr(attr, "allowBackup", ANDROID_ATTR_ALLOW_BACKUP) {
                    if let Some(b) = attr.as_bool() {
                        info.allow_backup = Some(b);
                    }
                } else if match_attr(
                    attr,
                    "usesCleartextTraffic",
                    ANDROID_ATTR_USES_CLEARTEXT_TRAFFIC,
                ) {
                    if let Some(b) = attr.as_bool() {
                        info.uses_cleartext_traffic = Some(b);
                    }
                } else if match_attr(attr, "name", ANDROID_ATTR_NAME) {
                    if let Some(s) = attr.as_str() {
                        info.application_name = Some(s.to_string());
                    }
                }
            }
        }
        "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
            let mut comp_name = None;
            let mut exported = None;
            for attr in &elem.attributes {
                if match_attr(attr, "name", ANDROID_ATTR_NAME) {
                    comp_name = attr.as_str().map(String::from);
                } else if match_attr(attr, "exported", ANDROID_ATTR_EXPORTED) {
                    exported = attr.as_bool();
                }
            }
            let has_intent_filter = elem.children.iter().any(|c| c.name == "intent-filter");
            info.components.push(AabManifestComponent {
                kind: elem.name.clone(),
                name: comp_name,
                exported,
                has_intent_filter,
            });
        }
        _ => {}
    }

    for child in &elem.children {
        extract_manifest_from_element(child, info, perms);
    }
}

const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

/// Encode a structured `AabManifestSpec` into authentic `aapt.pb.XmlNode` protobuf bytes.
pub fn encode_aapt_manifest(spec: &AabManifestSpec) -> Vec<u8> {
    let mut root = ProtoEncoder::new();
    root.write_submessage(1, |manifest| {
        manifest.write_string_field(3, "manifest");
        if let Some(ref pkg) = spec.package_name {
            manifest.write_submessage(4, |a| {
                a.write_string_field(2, "package");
                a.write_string_field(3, pkg);
            });
        }
        if let Some(vc) = spec.version_code {
            write_aapt_int_attr(manifest, "versionCode", ANDROID_ATTR_VERSION_CODE, vc);
        }
        if let Some(ref vn) = spec.version_name {
            write_aapt_str_attr(manifest, "versionName", ANDROID_ATTR_VERSION_NAME, vn);
        }
        if let Some(csdk) = spec.compile_sdk_version {
            write_aapt_int_attr(
                manifest,
                "compileSdkVersion",
                ANDROID_ATTR_COMPILE_SDK_VERSION,
                csdk,
            );
        }

        if spec.min_sdk_version.is_some() || spec.target_sdk_version.is_some() {
            manifest.write_submessage(5, |child_node| {
                child_node.write_submessage(1, |uses_sdk| {
                    uses_sdk.write_string_field(3, "uses-sdk");
                    if let Some(min_sdk) = spec.min_sdk_version {
                        write_aapt_int_attr(
                            uses_sdk,
                            "minSdkVersion",
                            ANDROID_ATTR_MIN_SDK_VERSION,
                            min_sdk,
                        );
                    }
                    if let Some(target_sdk) = spec.target_sdk_version {
                        write_aapt_int_attr(
                            uses_sdk,
                            "targetSdkVersion",
                            ANDROID_ATTR_TARGET_SDK_VERSION,
                            target_sdk,
                        );
                    }
                });
            });
        }

        for perm in &spec.permissions {
            manifest.write_submessage(5, |child_node| {
                child_node.write_submessage(1, |up| {
                    up.write_string_field(3, "uses-permission");
                    write_aapt_str_attr(up, "name", ANDROID_ATTR_NAME, perm);
                });
            });
        }

        if spec.debuggable.is_some()
            || spec.allow_backup.is_some()
            || spec.uses_cleartext_traffic.is_some()
            || spec.application_name.is_some()
            || !spec.components.is_empty()
        {
            manifest.write_submessage(5, |child_node| {
                child_node.write_submessage(1, |app| {
                    app.write_string_field(3, "application");
                    if let Some(ref name) = spec.application_name {
                        write_aapt_str_attr(app, "name", ANDROID_ATTR_NAME, name);
                    }
                    if let Some(dbg) = spec.debuggable {
                        write_aapt_bool_attr(app, "debuggable", ANDROID_ATTR_DEBUGGABLE, dbg);
                    }
                    if let Some(ab) = spec.allow_backup {
                        write_aapt_bool_attr(app, "allowBackup", ANDROID_ATTR_ALLOW_BACKUP, ab);
                    }
                    if let Some(ct) = spec.uses_cleartext_traffic {
                        write_aapt_bool_attr(
                            app,
                            "usesCleartextTraffic",
                            ANDROID_ATTR_USES_CLEARTEXT_TRAFFIC,
                            ct,
                        );
                    }
                    for comp in &spec.components {
                        app.write_submessage(5, |c_node| {
                            c_node.write_submessage(1, |c_elem| {
                                c_elem.write_string_field(3, &comp.kind);
                                if let Some(ref cname) = comp.name {
                                    write_aapt_str_attr(c_elem, "name", ANDROID_ATTR_NAME, cname);
                                }
                                if let Some(exp) = comp.exported {
                                    write_aapt_bool_attr(
                                        c_elem,
                                        "exported",
                                        ANDROID_ATTR_EXPORTED,
                                        exp,
                                    );
                                }
                                if comp.has_intent_filter {
                                    c_elem.write_submessage(5, |if_node| {
                                        if_node.write_submessage(1, |if_elem| {
                                            if_elem.write_string_field(3, "intent-filter");
                                        });
                                    });
                                }
                            });
                        });
                    }
                });
            });
        }
    });
    root.into_bytes()
}

fn write_aapt_str_attr(elem: &mut ProtoEncoder, name: &str, res_id: u32, val: &str) {
    elem.write_submessage(4, |a| {
        a.write_string_field(1, ANDROID_NS);
        a.write_string_field(2, name);
        a.write_string_field(3, val);
        if res_id != 0 {
            a.write_varint_field(5, u64::from(res_id));
        }
        a.write_submessage(6, |item| {
            item.write_submessage(2, |s| {
                s.write_string_field(1, val);
            });
        });
    });
}

fn write_aapt_int_attr(elem: &mut ProtoEncoder, name: &str, res_id: u32, val: i64) {
    elem.write_submessage(4, |a| {
        a.write_string_field(1, ANDROID_NS);
        a.write_string_field(2, name);
        a.write_string_field(3, &val.to_string());
        if res_id != 0 {
            a.write_varint_field(5, u64::from(res_id));
        }
        a.write_submessage(6, |item| {
            item.write_submessage(7, |prim| {
                prim.write_varint_field(6, u64::from(val as u32));
            });
        });
    });
}

fn write_aapt_bool_attr(elem: &mut ProtoEncoder, name: &str, res_id: u32, val: bool) {
    elem.write_submessage(4, |a| {
        a.write_string_field(1, ANDROID_NS);
        a.write_string_field(2, name);
        a.write_string_field(3, if val { "true" } else { "false" });
        if res_id != 0 {
            a.write_varint_field(5, u64::from(res_id));
        }
        a.write_submessage(6, |item| {
            item.write_submessage(7, |prim| {
                prim.write_bool_field(8, val);
            });
        });
    });
}

// ---------------------------------------------------------------------------
// android.bundle.BundleConfig (`BundleConfig.pb`) Decoder & Encoder
// ---------------------------------------------------------------------------

/// `android.bundle.SplitDimension.Value` enum.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SplitDimensionKind {
    Unspecified,
    Abi,
    ScreenDensity,
    Language,
    TextureCompressionFormat,
    DeviceTier,
    CountrySet,
    Unknown(u32),
}

impl SplitDimensionKind {
    pub fn from_proto(raw: u32) -> Self {
        match raw {
            0 => Self::Unspecified,
            1 => Self::Abi,
            2 => Self::ScreenDensity,
            3 => Self::Language,
            4 => Self::TextureCompressionFormat,
            6 => Self::DeviceTier,
            7 => Self::CountrySet,
            other => Self::Unknown(other),
        }
    }

    pub fn to_proto(self) -> u32 {
        match self {
            Self::Unspecified => 0,
            Self::Abi => 1,
            Self::ScreenDensity => 2,
            Self::Language => 3,
            Self::TextureCompressionFormat => 4,
            Self::DeviceTier => 6,
            Self::CountrySet => 7,
            Self::Unknown(n) => n,
        }
    }
}

/// Decoded `android.bundle.SplitDimension`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleSplitDimension {
    pub dimension: SplitDimensionKind,
    /// When `true`, splitting on this dimension is disabled (`negate = true` in `BundleConfig`).
    pub negate: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub suffix_stripping_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_suffix: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `android.bundle.BundleConfig.BundleType` enum.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BundleType {
    #[default]
    Regular,
    AssetOnly,
    Unknown(u32),
}

impl BundleType {
    pub fn from_proto(raw: u32) -> Self {
        match raw {
            0 => Self::Regular,
            1 => Self::AssetOnly,
            other => Self::Unknown(other),
        }
    }

    pub fn to_proto(self) -> u32 {
        match self {
            Self::Regular => 0,
            Self::AssetOnly => 1,
            Self::Unknown(n) => n,
        }
    }
}

/// Complete decoded `android.bundle.BundleConfig` (`BundleConfig.pb`).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleConfigDetails {
    pub bundletool_version: Option<String>,
    pub bundle_type: BundleType,
    pub split_dimensions: Vec<BundleSplitDimension>,
    /// Effective ABI splitting state (defaults to `true` unless negated in `splits_config`).
    pub split_abi_enabled: bool,
    /// Effective screen density splitting state (defaults to `true` unless negated).
    pub split_density_enabled: bool,
    /// Effective language splitting state (defaults to `true` unless negated).
    pub split_language_enabled: bool,
    pub uncompress_native_libraries: Option<bool>,
    pub uncompress_dex_files: Option<bool>,
    pub uncompressed_globs: Vec<String>,
    pub install_time_asset_compression: Option<String>,
}

/// Decode a `BundleConfig.pb` protobuf payload completely (bundletool, splits_config, optimizations, compression, type).
pub fn parse_bundle_config_detailed(bytes: &[u8]) -> Result<BundleConfigDetails, FastlaneError> {
    let mut dec = ProtoDecoder::new(bytes);
    let mut out = BundleConfigDetails {
        bundle_type: BundleType::Regular,
        split_abi_enabled: true,
        split_density_enabled: true,
        split_language_enabled: true,
        ..BundleConfigDetails::default()
    };

    while let Some(field) = dec.read_field()? {
        match (field.field_number, field.value) {
            // field 1: Bundletool { string version = 2; }
            (1, ProtoValue::Bytes(b)) => {
                let mut sub = dec.sub_decoder(b)?;
                while let Some(bf) = sub.read_field()? {
                    if bf.field_number == 2 {
                        if let ProtoValue::Bytes(vb) = bf.value {
                            out.bundletool_version = Some(String::from_utf8_lossy(vb).to_string());
                        }
                    }
                }
            }
            // field 2: Optimizations
            (2, ProtoValue::Bytes(b)) => {
                let mut sub = dec.sub_decoder(b)?;
                while let Some(of) = sub.read_field()? {
                    match (of.field_number, of.value) {
                        // field 1: SplitsConfig { repeated SplitDimension split_dimension = 1; }
                        (1, ProtoValue::Bytes(sb)) => {
                            let mut sc = sub.sub_decoder(sb)?;
                            while let Some(sf) = sc.read_field()? {
                                if sf.field_number == 1 {
                                    if let ProtoValue::Bytes(db) = sf.value {
                                        let dim = decode_split_dimension(sc.sub_decoder(db)?)?;
                                        out.split_dimensions.push(dim);
                                    }
                                }
                            }
                        }
                        // field 2: UncompressNativeLibraries { bool enabled = 1; }
                        (2, ProtoValue::Bytes(ub)) => {
                            let mut udec = sub.sub_decoder(ub)?;
                            let mut enabled = false;
                            while let Some(uf) = udec.read_field()? {
                                if uf.field_number == 1 {
                                    if let ProtoValue::Varint(v) = uf.value {
                                        enabled = v != 0;
                                    }
                                }
                            }
                            out.uncompress_native_libraries = Some(enabled);
                        }
                        // field 3: UncompressDexFiles { bool enabled = 1; }
                        (3, ProtoValue::Bytes(ub)) => {
                            let mut udec = sub.sub_decoder(ub)?;
                            let mut enabled = false;
                            while let Some(uf) = udec.read_field()? {
                                if uf.field_number == 1 {
                                    if let ProtoValue::Varint(v) = uf.value {
                                        enabled = v != 0;
                                    }
                                }
                            }
                            out.uncompress_dex_files = Some(enabled);
                        }
                        _ => {}
                    }
                }
            }
            // field 3: Compression
            (3, ProtoValue::Bytes(b)) => {
                let mut sub = dec.sub_decoder(b)?;
                while let Some(cf) = sub.read_field()? {
                    match (cf.field_number, cf.value) {
                        (1, ProtoValue::Bytes(gb)) => {
                            out.uncompressed_globs
                                .push(String::from_utf8_lossy(gb).to_string());
                        }
                        (2, ProtoValue::Varint(v)) => {
                            out.install_time_asset_compression = Some(
                                match v {
                                    1 => "uncompressed",
                                    2 => "compressed",
                                    _ => "unspecified",
                                }
                                .to_string(),
                            );
                        }
                        _ => {}
                    }
                }
            }
            // field 6: BundleType type = 6;
            (6, ProtoValue::Varint(v)) => {
                out.bundle_type = BundleType::from_proto(v as u32);
            }
            _ => {}
        }
    }

    out.uncompressed_globs.sort();
    // Apply split dimension negate flags cleanly
    for dim in &out.split_dimensions {
        match dim.dimension {
            SplitDimensionKind::Abi => out.split_abi_enabled = !dim.negate,
            SplitDimensionKind::ScreenDensity => out.split_density_enabled = !dim.negate,
            SplitDimensionKind::Language => out.split_language_enabled = !dim.negate,
            _ => {}
        }
    }

    Ok(out)
}

fn decode_split_dimension(
    mut dec: ProtoDecoder<'_>,
) -> Result<BundleSplitDimension, FastlaneError> {
    let mut dimension = SplitDimensionKind::Unspecified;
    let mut negate = false;
    let mut suffix_stripping_enabled = false;
    let mut default_suffix = None;

    while let Some(field) = dec.read_field()? {
        match (field.field_number, field.value) {
            (1, ProtoValue::Varint(v)) => {
                dimension = SplitDimensionKind::from_proto(v as u32);
            }
            (2, ProtoValue::Varint(v)) => {
                negate = v != 0;
            }
            (3, ProtoValue::Bytes(b)) => {
                let mut sub = dec.sub_decoder(b)?;
                while let Some(sf) = sub.read_field()? {
                    match (sf.field_number, sf.value) {
                        (1, ProtoValue::Varint(v)) => {
                            suffix_stripping_enabled = v != 0;
                        }
                        (2, ProtoValue::Bytes(sb)) => {
                            let s = String::from_utf8_lossy(sb).to_string();
                            if !s.is_empty() {
                                default_suffix = Some(s);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    Ok(BundleSplitDimension {
        dimension,
        negate,
        suffix_stripping_enabled,
        default_suffix,
    })
}

/// Encode a rich `BundleConfigDetails` into authentic `BundleConfig.pb` protobuf bytes.
pub fn encode_bundle_config_detailed(cfg: &BundleConfigDetails) -> Vec<u8> {
    let mut enc = ProtoEncoder::new();
    if let Some(ref ver) = cfg.bundletool_version {
        enc.write_submessage(1, |bt| {
            bt.write_string_field(2, ver);
        });
    }
    if !cfg.split_dimensions.is_empty()
        || cfg.uncompress_native_libraries.is_some()
        || cfg.uncompress_dex_files.is_some()
    {
        enc.write_submessage(2, |opt| {
            if !cfg.split_dimensions.is_empty() {
                opt.write_submessage(1, |sc| {
                    for dim in &cfg.split_dimensions {
                        sc.write_submessage(1, |d| {
                            d.write_varint_field(1, u64::from(dim.dimension.to_proto()));
                            if dim.negate {
                                d.write_bool_field(2, true);
                            }
                            if dim.suffix_stripping_enabled || dim.default_suffix.is_some() {
                                d.write_submessage(3, |ss| {
                                    if dim.suffix_stripping_enabled {
                                        ss.write_bool_field(1, true);
                                    }
                                    if let Some(ref suf) = dim.default_suffix {
                                        ss.write_string_field(2, suf);
                                    }
                                });
                            }
                        });
                    }
                });
            }
            if let Some(unl) = cfg.uncompress_native_libraries {
                opt.write_submessage(2, |u| {
                    u.write_bool_field(1, unl);
                });
            }
            if let Some(udex) = cfg.uncompress_dex_files {
                opt.write_submessage(3, |u| {
                    u.write_bool_field(1, udex);
                });
            }
        });
    }
    if !cfg.uncompressed_globs.is_empty() || cfg.install_time_asset_compression.is_some() {
        enc.write_submessage(3, |comp| {
            for g in &cfg.uncompressed_globs {
                comp.write_string_field(1, g);
            }
            if let Some(ref mode) = cfg.install_time_asset_compression {
                let code = match mode.as_str() {
                    "uncompressed" => 1,
                    "compressed" => 2,
                    _ => 0,
                };
                if code != 0 {
                    comp.write_varint_field(2, code);
                }
            }
        });
    }
    if cfg.bundle_type != BundleType::Regular {
        enc.write_varint_field(6, u64::from(cfg.bundle_type.to_proto()));
    }
    enc.into_bytes()
}

// ---------------------------------------------------------------------------
// Complete `.aab` Protobuf Inspection & Play Store Release Preflight
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AabPreflightSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AabPreflightIssue {
    pub severity: AabPreflightSeverity,
    pub code: String,
    pub message: String,
}

/// Complete protobuf inspection report of an Android App Bundle (`.aab`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AabProtobufReport {
    pub manifest: AabManifestInfo,
    pub bundle_config: Option<BundleConfigDetails>,
    pub modules: Vec<String>,
    pub native_abis: Vec<String>,
    pub is_signed: bool,
    pub entry_count: usize,
    pub total_uncompressed_bytes: usize,
    pub sha256: String,
}

/// Play Store release preflight report for an `.aab` archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AabReleasePreflightReport {
    pub valid: bool,
    pub report: AabProtobufReport,
    pub errors: Vec<AabPreflightIssue>,
    pub warnings: Vec<AabPreflightIssue>,
}

/// Inspect an Android App Bundle (`.aab`) directly from bytes using the pure-Rust protobuf decoder.
pub fn inspect_aab_protobuf_bytes(
    bytes: &[u8],
    limits: ZipLimits,
) -> Result<AabProtobufReport, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    if !zip.contains("base/manifest/AndroidManifest.xml") {
        return Err(FastlaneError::ArchiveError {
            message: "AAB archive missing base/manifest/AndroidManifest.xml".to_string(),
        });
    }
    let manifest_bytes = zip.read_entry("base/manifest/AndroidManifest.xml")?;
    let manifest = parse_aapt_manifest(&manifest_bytes)?;

    let bundle_config = if zip.contains("BundleConfig.pb") {
        let pb_bytes = zip.read_entry("BundleConfig.pb")?;
        Some(parse_bundle_config_detailed(&pb_bytes)?)
    } else {
        None
    };

    let mut modules = BTreeSet::new();
    let mut native_abis = BTreeSet::new();
    let mut is_signed = false;

    for entry in zip.entries() {
        let parts: Vec<&str> = entry.name.split('/').collect();
        if parts.len() == 3
            && parts.get(1).copied() == Some("manifest")
            && parts.get(2).copied() == Some("AndroidManifest.xml")
        {
            if let Some(m) = parts.first() {
                modules.insert((*m).to_string());
            }
        }
        if parts.len() >= 4 && parts.get(1).copied() == Some("lib") {
            if let Some(abi) = parts.get(2) {
                if !abi.is_empty() {
                    native_abis.insert((*abi).to_string());
                }
            }
        }
        if entry.name.starts_with("META-INF/") {
            let upper = entry.name.to_ascii_uppercase();
            if upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC") {
                is_signed = true;
            }
        }
    }

    Ok(AabProtobufReport {
        manifest,
        bundle_config,
        modules: modules.into_iter().collect(),
        native_abis: native_abis.into_iter().collect(),
        is_signed,
        entry_count: zip.entries().len(),
        total_uncompressed_bytes: zip.total_declared_uncompressed(),
        sha256: hex_encode(&sha256(bytes)),
    })
}

/// Inspect an `.aab` file on disk using the pure-Rust protobuf decoder.
pub fn inspect_aab_protobuf_file(
    path: &Path,
    limits: ZipLimits,
) -> Result<AabProtobufReport, FastlaneError> {
    let bytes = fs::read(path)?;
    inspect_aab_protobuf_bytes(&bytes, limits)
}

/// Validate a decoded `.aab` protobuf report against Google Play release policies.
pub fn validate_aab_release(
    report: &AabProtobufReport,
    min_target_sdk: i64,
) -> AabReleasePreflightReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if report.manifest.package_name.is_none() {
        errors.push(AabPreflightIssue {
            severity: AabPreflightSeverity::Error,
            code: "aab_missing_package_name".to_string(),
            message: "base/manifest/AndroidManifest.xml is missing package attribute".to_string(),
        });
    }
    if report.manifest.version_code.is_none() {
        errors.push(AabPreflightIssue {
            severity: AabPreflightSeverity::Error,
            code: "aab_missing_version_code".to_string(),
            message: "base/manifest/AndroidManifest.xml is missing android:versionCode".to_string(),
        });
    }
    if report.manifest.debuggable == Some(true) {
        errors.push(AabPreflightIssue {
            severity: AabPreflightSeverity::Error,
            code: "aab_debuggable_true".to_string(),
            message: "Release blocker: base/manifest/AndroidManifest.xml sets android:debuggable=\"true\" — Google Play rejects debuggable bundles".to_string(),
        });
    }
    if let Some(target_sdk) = report.manifest.target_sdk_version {
        if target_sdk < min_target_sdk {
            errors.push(AabPreflightIssue {
                severity: AabPreflightSeverity::Error,
                code: "aab_target_sdk_too_low".to_string(),
                message: format!(
                    "android:targetSdkVersion ({target_sdk}) is below Google Play minimum ({min_target_sdk})"
                ),
            });
        }
        // Android 12+ (API 31+) requires explicit android:exported on any component with <intent-filter>
        if target_sdk >= 31 {
            for comp in &report.manifest.components {
                if comp.has_intent_filter && comp.exported.is_none() {
                    errors.push(AabPreflightIssue {
                        severity: AabPreflightSeverity::Error,
                        code: "aab_missing_android_exported".to_string(),
                        message: format!(
                            "Android 12+ blocker: <{}> '{}' declares <intent-filter> without explicit android:exported",
                            comp.kind,
                            comp.name.as_deref().unwrap_or("<unnamed>")
                        ),
                    });
                }
            }
        }
    } else {
        warnings.push(AabPreflightIssue {
            severity: AabPreflightSeverity::Warning,
            code: "aab_missing_target_sdk".to_string(),
            message: "base/manifest/AndroidManifest.xml does not declare android:targetSdkVersion"
                .to_string(),
        });
    }

    if report.manifest.uses_cleartext_traffic == Some(true) {
        warnings.push(AabPreflightIssue {
            severity: AabPreflightSeverity::Warning,
            code: "aab_cleartext_traffic_enabled".to_string(),
            message: "android:usesCleartextTraffic=\"true\" allows unencrypted HTTP traffic"
                .to_string(),
        });
    }

    match &report.bundle_config {
        None => {
            warnings.push(AabPreflightIssue {
                severity: AabPreflightSeverity::Warning,
                code: "aab_missing_bundle_config".to_string(),
                message: "AAB archive is missing BundleConfig.pb".to_string(),
            });
        }
        Some(cfg) => {
            if !cfg.split_abi_enabled && !report.native_abis.is_empty() {
                warnings.push(AabPreflightIssue {
                    severity: AabPreflightSeverity::Warning,
                    code: "aab_abi_splits_disabled".to_string(),
                    message: "BundleConfig.pb disables ABI splits (negate=true) while native .so libraries are present, inflating APK download size".to_string(),
                });
            }
        }
    }

    AabReleasePreflightReport {
        valid: errors.is_empty(),
        report: report.clone(),
        errors,
        warnings,
    }
}

use crate::crypto::{base64_decode, base64_encode};
use crate::error::FastlaneError;
use crate::match_vault::{parse_xml_plist_value, PlistValue};
use std::collections::{BTreeMap, BTreeSet};

pub const BPLIST_MAGIC: &[u8; 8] = b"bplist00";
const BPLIST_TRAILER_LEN: usize = 32;
const MAX_BPLIST_DEPTH: usize = 32;
const MAX_BPLIST_OBJECTS: usize = 65_536;
const MAX_BPLIST_COLLECTION_LEN: usize = 16_384;
const MAX_BPLIST_BYTES_FIELD: usize = 4 * 1024 * 1024;
const APPLE_EPOCH_UNIX_SECS: i64 = 978_307_200; // 2001-01-01T00:00:00Z

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlistFormat {
    Xml,
    Binary,
}

/// Detect whether raw bytes are an Apple binary plist (`bplist00`) or XML plist.
pub fn detect_plist_format(bytes: &[u8]) -> Result<PlistFormat, FastlaneError> {
    if bytes.starts_with(BPLIST_MAGIC) {
        return Ok(PlistFormat::Binary);
    }
    let trimmed = bytes
        .iter()
        .copied()
        .skip_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .take(16)
        .collect::<Vec<u8>>();
    if trimmed.starts_with(b"<?xml") || trimmed.starts_with(b"<plist") {
        return Ok(PlistFormat::Xml);
    }
    Err(FastlaneError::PlistError {
        message: "unrecognized plist format (expected bplist00 or XML plist)".to_string(),
    })
}

/// Parse either an Apple binary plist (`bplist00`) or an XML plist into a `PlistValue`.
pub fn parse_plist_bytes(bytes: &[u8]) -> Result<(PlistFormat, PlistValue), FastlaneError> {
    match detect_plist_format(bytes)? {
        PlistFormat::Binary => Ok((PlistFormat::Binary, parse_bplist(bytes)?)),
        PlistFormat::Xml => {
            let xml = std::str::from_utf8(bytes).map_err(|e| FastlaneError::PlistError {
                message: format!("XML plist is not valid UTF-8: {e}"),
            })?;
            let val = parse_xml_plist_value(xml).map_err(|e| FastlaneError::PlistError {
                message: e.to_string(),
            })?;
            Ok((PlistFormat::Xml, val))
        }
    }
}

/// Parse an Apple `bplist00` binary property list safely (zero panics, cycle & bounds checked).
pub fn parse_bplist(data: &[u8]) -> Result<PlistValue, FastlaneError> {
    if data.len() < BPLIST_MAGIC.len() + BPLIST_TRAILER_LEN {
        return Err(FastlaneError::PlistError {
            message: format!(
                "bplist00 too short ({} bytes, minimum {})",
                data.len(),
                BPLIST_MAGIC.len() + BPLIST_TRAILER_LEN
            ),
        });
    }
    if data.get(..8) != Some(BPLIST_MAGIC.as_slice()) {
        return Err(FastlaneError::PlistError {
            message: "invalid bplist magic header (expected 'bplist00')".to_string(),
        });
    }

    let trailer_start = data.len() - BPLIST_TRAILER_LEN;
    let trailer = data
        .get(trailer_start..)
        .ok_or_else(|| FastlaneError::PlistError {
            message: "missing bplist trailer".to_string(),
        })?;

    let offset_int_size = *trailer.get(6).ok_or_else(|| FastlaneError::PlistError {
        message: "missing offset_int_size".to_string(),
    })? as usize;
    let object_ref_size = *trailer.get(7).ok_or_else(|| FastlaneError::PlistError {
        message: "missing object_ref_size".to_string(),
    })? as usize;

    if !matches!(offset_int_size, 1 | 2 | 4 | 8) {
        return Err(FastlaneError::PlistError {
            message: format!("invalid bplist offset_int_size: {offset_int_size}"),
        });
    }
    if !matches!(object_ref_size, 1 | 2 | 4 | 8) {
        return Err(FastlaneError::PlistError {
            message: format!("invalid bplist object_ref_size: {object_ref_size}"),
        });
    }

    let num_objects = read_be_u64(trailer.get(8..16))?;
    let top_object = read_be_u64(trailer.get(16..24))?;
    let offset_table_offset = read_be_u64(trailer.get(24..32))?;

    if num_objects == 0 || num_objects as usize > MAX_BPLIST_OBJECTS {
        return Err(FastlaneError::PlistError {
            message: format!(
                "invalid bplist num_objects: {num_objects} (max {MAX_BPLIST_OBJECTS})"
            ),
        });
    }
    if top_object >= num_objects {
        return Err(FastlaneError::PlistError {
            message: format!("bplist top_object {top_object} >= num_objects {num_objects}"),
        });
    }

    let num_objects_usize = num_objects as usize;
    let offset_table_start =
        usize::try_from(offset_table_offset).map_err(|_| FastlaneError::PlistError {
            message: "bplist offset_table_offset overflow".to_string(),
        })?;
    let offset_table_len = num_objects_usize
        .checked_mul(offset_int_size)
        .ok_or_else(|| FastlaneError::PlistError {
            message: "bplist offset table size overflow".to_string(),
        })?;
    let offset_table_end = offset_table_start
        .checked_add(offset_table_len)
        .ok_or_else(|| FastlaneError::PlistError {
            message: "bplist offset table end overflow".to_string(),
        })?;
    if offset_table_start < BPLIST_MAGIC.len() || offset_table_end > trailer_start {
        return Err(FastlaneError::PlistError {
            message: format!(
                "bplist offset table bounds {offset_table_start}..{offset_table_end} invalid for trailer at {trailer_start}"
            ),
        });
    }

    let mut offsets = Vec::with_capacity(num_objects_usize);
    for i in 0..num_objects_usize {
        let pos = offset_table_start + i * offset_int_size;
        let raw_slice =
            data.get(pos..pos + offset_int_size)
                .ok_or_else(|| FastlaneError::PlistError {
                    message: "offset table entry out of bounds".to_string(),
                })?;
        let off = read_be_uint(raw_slice)?;
        let off_usize = usize::try_from(off).map_err(|_| FastlaneError::PlistError {
            message: "object offset overflow".to_string(),
        })?;
        if off_usize < BPLIST_MAGIC.len() || off_usize >= offset_table_start {
            return Err(FastlaneError::PlistError {
                message: format!(
                    "bplist object {i} offset {off_usize} out of object area 8..{offset_table_start}"
                ),
            });
        }
        offsets.push(off_usize);
    }

    let ctx = BplistReader {
        data,
        object_area_end: offset_table_start,
        offsets,
        object_ref_size,
    };
    let mut visiting = BTreeSet::new();
    ctx.read_object(top_object as usize, 0, &mut visiting)
}

struct BplistReader<'a> {
    data: &'a [u8],
    object_area_end: usize,
    offsets: Vec<usize>,
    object_ref_size: usize,
}

impl<'a> BplistReader<'a> {
    fn read_object(
        &self,
        obj_idx: usize,
        depth: usize,
        visiting: &mut BTreeSet<usize>,
    ) -> Result<PlistValue, FastlaneError> {
        if depth >= MAX_BPLIST_DEPTH {
            return Err(FastlaneError::PlistError {
                message: "bplist maximum nesting depth exceeded".to_string(),
            });
        }
        if !visiting.insert(obj_idx) {
            return Err(FastlaneError::PlistError {
                message: format!("cyclic bplist object reference detected at index {obj_idx}"),
            });
        }

        let res = self.read_object_inner(obj_idx, depth, visiting);
        visiting.remove(&obj_idx);
        res
    }

    fn read_object_inner(
        &self,
        obj_idx: usize,
        depth: usize,
        visiting: &mut BTreeSet<usize>,
    ) -> Result<PlistValue, FastlaneError> {
        let offset = *self
            .offsets
            .get(obj_idx)
            .ok_or_else(|| FastlaneError::PlistError {
                message: format!("bplist object reference {obj_idx} out of range"),
            })?;
        let marker = *self
            .data
            .get(offset)
            .ok_or_else(|| FastlaneError::PlistError {
                message: format!("bplist object marker at offset {offset} out of bounds"),
            })?;

        let high = marker & 0xf0;
        let low = marker & 0x0f;

        match high {
            0x00 => match low {
                0x00 => Ok(PlistValue::String(String::new())),
                0x08 => Ok(PlistValue::Bool(false)),
                0x09 => Ok(PlistValue::Bool(true)),
                0x0f => Ok(PlistValue::String(String::new())),
                other => Err(FastlaneError::PlistError {
                    message: format!("unsupported bplist singleton marker 0x0{other:x}"),
                }),
            },
            0x10 => {
                let (val, _) = self.read_int_at(offset)?;
                Ok(PlistValue::Integer(val))
            }
            0x20 => {
                if low == 2 {
                    let slice = self.slice_checked(offset + 1, 4)?;
                    let mut arr = [0u8; 4];
                    arr.copy_from_slice(slice);
                    let f = f32::from_be_bytes(arr);
                    Ok(PlistValue::Real(format!("{f}")))
                } else if low == 3 {
                    let slice = self.slice_checked(offset + 1, 8)?;
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(slice);
                    let f = f64::from_be_bytes(arr);
                    Ok(PlistValue::Real(format!("{f}")))
                } else {
                    Err(FastlaneError::PlistError {
                        message: format!("unsupported bplist real size nibble 0x{low:x}"),
                    })
                }
            }
            0x30 => {
                if low != 3 {
                    return Err(FastlaneError::PlistError {
                        message: format!("unsupported bplist date marker 0x{marker:02x}"),
                    });
                }
                let slice = self.slice_checked(offset + 1, 8)?;
                let mut arr = [0u8; 8];
                arr.copy_from_slice(slice);
                let secs_since_2001 = f64::from_be_bytes(arr);
                if !secs_since_2001.is_finite() {
                    return Err(FastlaneError::PlistError {
                        message: "bplist date value is non-finite".to_string(),
                    });
                }
                let unix_secs =
                    APPLE_EPOCH_UNIX_SECS.saturating_add(secs_since_2001.round() as i64);
                Ok(PlistValue::Date(format_unix_iso8601(unix_secs)))
            }
            0x40 => {
                let (len, data_start) = self.read_count(offset, low)?;
                if len > MAX_BPLIST_BYTES_FIELD {
                    return Err(FastlaneError::PlistError {
                        message: format!("bplist data field too large ({len} bytes)"),
                    });
                }
                let raw = self.slice_checked(data_start, len)?;
                Ok(PlistValue::Data(base64_encode(raw)))
            }
            0x50 => {
                let (len, data_start) = self.read_count(offset, low)?;
                if len > MAX_BPLIST_BYTES_FIELD {
                    return Err(FastlaneError::PlistError {
                        message: format!("bplist ASCII string too large ({len} bytes)"),
                    });
                }
                let raw = self.slice_checked(data_start, len)?;
                let s = match std::str::from_utf8(raw) {
                    Ok(valid) => valid.to_string(),
                    Err(_) => raw.iter().map(|&b| b as char).collect(),
                };
                Ok(PlistValue::String(s))
            }
            0x60 => {
                let (char_count, data_start) = self.read_count(offset, low)?;
                let byte_len =
                    char_count
                        .checked_mul(2)
                        .ok_or_else(|| FastlaneError::PlistError {
                            message: "bplist UTF-16 string byte length overflow".to_string(),
                        })?;
                if byte_len > MAX_BPLIST_BYTES_FIELD {
                    return Err(FastlaneError::PlistError {
                        message: format!("bplist UTF-16 string too large ({byte_len} bytes)"),
                    });
                }
                let raw = self.slice_checked(data_start, byte_len)?;
                let mut units = Vec::with_capacity(char_count);
                for &[hi, lo] in raw.as_chunks::<2>().0 {
                    units.push(u16::from_be_bytes([hi, lo]));
                }
                let s = String::from_utf16(&units).map_err(|e| FastlaneError::PlistError {
                    message: format!("invalid UTF-16BE string in bplist: {e}"),
                })?;
                Ok(PlistValue::String(s))
            }
            0x80 => {
                let nbytes = (low as usize) + 1;
                if nbytes > 8 {
                    return Err(FastlaneError::PlistError {
                        message: format!("unsupported bplist UID width: {nbytes}"),
                    });
                }
                let raw = self.slice_checked(offset + 1, nbytes)?;
                let val = read_be_uint(raw)?;
                Ok(PlistValue::Integer(val as i64))
            }
            0xa0 | 0xc0 => {
                let (count, refs_start) = self.read_count(offset, low)?;
                if count > MAX_BPLIST_COLLECTION_LEN {
                    return Err(FastlaneError::PlistError {
                        message: format!("bplist array/set too large ({count} items)"),
                    });
                }
                let total_ref_bytes = count.checked_mul(self.object_ref_size).ok_or_else(|| {
                    FastlaneError::PlistError {
                        message: "bplist array ref size overflow".to_string(),
                    }
                })?;
                let refs_slice = self.slice_checked(refs_start, total_ref_bytes)?;
                let mut out = Vec::with_capacity(count);
                for i in 0..count {
                    let start = i * self.object_ref_size;
                    let ref_bytes = refs_slice
                        .get(start..start + self.object_ref_size)
                        .ok_or_else(|| FastlaneError::PlistError {
                            message: "array ref slice out of bounds".to_string(),
                        })?;
                    let child_idx = read_be_uint(ref_bytes)? as usize;
                    out.push(self.read_object(child_idx, depth + 1, visiting)?);
                }
                Ok(PlistValue::Array(out))
            }
            0xd0 => {
                let (count, refs_start) = self.read_count(offset, low)?;
                if count > MAX_BPLIST_COLLECTION_LEN {
                    return Err(FastlaneError::PlistError {
                        message: format!("bplist dict too large ({count} entries)"),
                    });
                }
                let half_bytes = count.checked_mul(self.object_ref_size).ok_or_else(|| {
                    FastlaneError::PlistError {
                        message: "bplist dict ref size overflow".to_string(),
                    }
                })?;
                let total_bytes =
                    half_bytes
                        .checked_mul(2)
                        .ok_or_else(|| FastlaneError::PlistError {
                            message: "bplist dict total ref size overflow".to_string(),
                        })?;
                let refs_slice = self.slice_checked(refs_start, total_bytes)?;
                let mut map = BTreeMap::new();
                for i in 0..count {
                    let k_start = i * self.object_ref_size;
                    let v_start = half_bytes + k_start;
                    let k_ref = refs_slice
                        .get(k_start..k_start + self.object_ref_size)
                        .ok_or_else(|| FastlaneError::PlistError {
                            message: "dict key ref out of bounds".to_string(),
                        })?;
                    let v_ref = refs_slice
                        .get(v_start..v_start + self.object_ref_size)
                        .ok_or_else(|| FastlaneError::PlistError {
                            message: "dict val ref out of bounds".to_string(),
                        })?;
                    let key_idx = read_be_uint(k_ref)? as usize;
                    let val_idx = read_be_uint(v_ref)? as usize;
                    let key_val = self.read_object(key_idx, depth + 1, visiting)?;
                    let key_str = match key_val {
                        PlistValue::String(s) => s,
                        PlistValue::Integer(n) => n.to_string(),
                        other => {
                            return Err(FastlaneError::PlistError {
                                message: format!("bplist dict key is not a string: {other:?}"),
                            });
                        }
                    };
                    let val = self.read_object(val_idx, depth + 1, visiting)?;
                    map.insert(key_str, val);
                }
                Ok(PlistValue::Dict(map))
            }
            _ => Err(FastlaneError::PlistError {
                message: format!("unsupported bplist object marker 0x{marker:02x}"),
            }),
        }
    }

    fn slice_checked(&self, start: usize, len: usize) -> Result<&'a [u8], FastlaneError> {
        let end = start
            .checked_add(len)
            .ok_or_else(|| FastlaneError::PlistError {
                message: "bplist slice length overflow".to_string(),
            })?;
        if end > self.object_area_end {
            return Err(FastlaneError::PlistError {
                message: format!(
                    "bplist slice {start}..{end} exceeds object area end {}",
                    self.object_area_end
                ),
            });
        }
        self.data
            .get(start..end)
            .ok_or_else(|| FastlaneError::PlistError {
                message: "bplist slice out of bounds".to_string(),
            })
    }

    fn read_int_at(&self, offset: usize) -> Result<(i64, usize), FastlaneError> {
        let marker = *self
            .data
            .get(offset)
            .ok_or_else(|| FastlaneError::PlistError {
                message: "bplist int marker out of bounds".to_string(),
            })?;
        if (marker & 0xf0) != 0x10 {
            return Err(FastlaneError::PlistError {
                message: format!("expected bplist int marker 0x1n, found 0x{marker:02x}"),
            });
        }
        let exp = (marker & 0x0f) as u32;
        if exp > 4 {
            return Err(FastlaneError::PlistError {
                message: format!("invalid bplist int exponent {exp}"),
            });
        }
        let byte_len = 1usize << exp;
        let bytes = self.slice_checked(offset + 1, byte_len)?;
        let val = match byte_len {
            1 | 2 | 4 => read_be_uint(bytes)? as i64,
            8 => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(bytes);
                i64::from_be_bytes(arr)
            }
            16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                let wide = i128::from_be_bytes(arr);
                i64::try_from(wide).map_err(|_| FastlaneError::PlistError {
                    message: "bplist 16-byte integer out of i64 range".to_string(),
                })?
            }
            _ => {
                return Err(FastlaneError::PlistError {
                    message: format!("unsupported bplist int width {byte_len}"),
                });
            }
        };
        Ok((val, offset + 1 + byte_len))
    }

    fn read_count(&self, offset: usize, low: u8) -> Result<(usize, usize), FastlaneError> {
        if low < 0x0f {
            Ok((low as usize, offset + 1))
        } else {
            let (count_i64, next_pos) = self.read_int_at(offset + 1)?;
            if count_i64 < 0 {
                return Err(FastlaneError::PlistError {
                    message: format!("negative bplist extended count: {count_i64}"),
                });
            }
            let count = usize::try_from(count_i64).map_err(|_| FastlaneError::PlistError {
                message: "bplist extended count overflow".to_string(),
            })?;
            Ok((count, next_pos))
        }
    }
}

/// Encode a `PlistValue` into a valid Apple `bplist00` binary property list.
pub fn encode_bplist(root: &PlistValue) -> Result<Vec<u8>, FastlaneError> {
    let mut encoder = BplistEncoder {
        objects: Vec::new(),
    };
    let root_idx = encoder.push_value(root, 0)?;

    let num_objects = encoder.objects.len();
    let object_ref_size: usize = if num_objects <= 0xff {
        1
    } else if num_objects <= 0xffff {
        2
    } else {
        4
    };

    let mut out = Vec::new();
    out.extend_from_slice(BPLIST_MAGIC);
    let mut offsets = Vec::with_capacity(num_objects);

    for obj in &encoder.objects {
        offsets.push(out.len());
        write_encoded_object(obj, object_ref_size, &mut out)?;
    }

    let offset_table_offset = out.len();
    let offset_int_size: usize = if offset_table_offset <= 0xff {
        1
    } else if offset_table_offset <= 0xffff {
        2
    } else if offset_table_offset <= 0xffff_ffff {
        4
    } else {
        8
    };

    for &off in &offsets {
        write_be_uint(off as u64, offset_int_size, &mut out);
    }

    // 32-byte trailer
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_int_size as u8);
    out.push(object_ref_size as u8);
    out.extend_from_slice(&(num_objects as u64).to_be_bytes());
    out.extend_from_slice(&(root_idx as u64).to_be_bytes());
    out.extend_from_slice(&(offset_table_offset as u64).to_be_bytes());

    Ok(out)
}

enum FlatObj {
    Bool(bool),
    Int(i64),
    Real(f64),
    Date(f64),
    Data(Vec<u8>),
    String(String),
    Array(Vec<usize>),
    Dict(Vec<(usize, usize)>),
}

struct BplistEncoder {
    objects: Vec<FlatObj>,
}

impl BplistEncoder {
    fn push_value(&mut self, val: &PlistValue, depth: usize) -> Result<usize, FastlaneError> {
        if depth >= MAX_BPLIST_DEPTH {
            return Err(FastlaneError::PlistError {
                message: "bplist encode nesting depth exceeded".to_string(),
            });
        }
        match val {
            PlistValue::Bool(b) => {
                let idx = self.objects.len();
                self.objects.push(FlatObj::Bool(*b));
                Ok(idx)
            }
            PlistValue::Integer(n) => {
                let idx = self.objects.len();
                self.objects.push(FlatObj::Int(*n));
                Ok(idx)
            }
            PlistValue::Real(s) => {
                let f = s.parse::<f64>().unwrap_or(0.0);
                let idx = self.objects.len();
                self.objects.push(FlatObj::Real(f));
                Ok(idx)
            }
            PlistValue::Date(s) => {
                let unix = parse_iso8601_unix(s).unwrap_or(APPLE_EPOCH_UNIX_SECS);
                let secs = (unix - APPLE_EPOCH_UNIX_SECS) as f64;
                let idx = self.objects.len();
                self.objects.push(FlatObj::Date(secs));
                Ok(idx)
            }
            PlistValue::Data(b64) => {
                let raw = base64_decode(b64).unwrap_or_default();
                let idx = self.objects.len();
                self.objects.push(FlatObj::Data(raw));
                Ok(idx)
            }
            PlistValue::String(s) => {
                let idx = self.objects.len();
                self.objects.push(FlatObj::String(s.clone()));
                Ok(idx)
            }
            PlistValue::Array(items) => {
                let idx = self.objects.len();
                self.objects.push(FlatObj::Array(Vec::new()));
                let mut refs = Vec::with_capacity(items.len());
                for item in items {
                    refs.push(self.push_value(item, depth + 1)?);
                }
                if let Some(slot) = self.objects.get_mut(idx) {
                    *slot = FlatObj::Array(refs);
                }
                Ok(idx)
            }
            PlistValue::Dict(map) => {
                let idx = self.objects.len();
                self.objects.push(FlatObj::Dict(Vec::new()));
                let mut pairs = Vec::with_capacity(map.len());
                for (k, v) in map {
                    let k_idx = self.push_value(&PlistValue::String(k.clone()), depth + 1)?;
                    let v_idx = self.push_value(v, depth + 1)?;
                    pairs.push((k_idx, v_idx));
                }
                if let Some(slot) = self.objects.get_mut(idx) {
                    *slot = FlatObj::Dict(pairs);
                }
                Ok(idx)
            }
        }
    }
}

fn write_count_header(high: u8, count: usize, out: &mut Vec<u8>) {
    if count < 15 {
        out.push(high | (count as u8));
    } else {
        out.push(high | 0x0f);
        if count <= 0xff {
            out.push(0x10);
            out.push(count as u8);
        } else if count <= 0xffff {
            out.push(0x11);
            out.extend_from_slice(&(count as u16).to_be_bytes());
        } else {
            out.push(0x12);
            out.extend_from_slice(&(count as u32).to_be_bytes());
        }
    }
}

fn write_encoded_object(
    obj: &FlatObj,
    ref_size: usize,
    out: &mut Vec<u8>,
) -> Result<(), FastlaneError> {
    match obj {
        FlatObj::Bool(false) => out.push(0x08),
        FlatObj::Bool(true) => out.push(0x09),
        FlatObj::Int(n) => {
            if *n >= 0 && *n <= 0xff {
                out.push(0x10);
                out.push(*n as u8);
            } else if *n >= 0 && *n <= 0xffff {
                out.push(0x11);
                out.extend_from_slice(&(*n as u16).to_be_bytes());
            } else if *n >= 0 && *n <= 0xffff_ffff {
                out.push(0x12);
                out.extend_from_slice(&(*n as u32).to_be_bytes());
            } else {
                out.push(0x13);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
        FlatObj::Real(f) => {
            out.push(0x23);
            out.extend_from_slice(&f.to_be_bytes());
        }
        FlatObj::Date(secs) => {
            out.push(0x33);
            out.extend_from_slice(&secs.to_be_bytes());
        }
        FlatObj::Data(raw) => {
            write_count_header(0x40, raw.len(), out);
            out.extend_from_slice(raw);
        }
        FlatObj::String(s) => {
            if s.is_ascii() {
                write_count_header(0x50, s.len(), out);
                out.extend_from_slice(s.as_bytes());
            } else {
                let units: Vec<u16> = s.encode_utf16().collect();
                write_count_header(0x60, units.len(), out);
                for u in units {
                    out.extend_from_slice(&u.to_be_bytes());
                }
            }
        }
        FlatObj::Array(refs) => {
            write_count_header(0xa0, refs.len(), out);
            for &r in refs {
                write_be_uint(r as u64, ref_size, out);
            }
        }
        FlatObj::Dict(pairs) => {
            write_count_header(0xd0, pairs.len(), out);
            for &(k, _) in pairs {
                write_be_uint(k as u64, ref_size, out);
            }
            for &(_, v) in pairs {
                write_be_uint(v as u64, ref_size, out);
            }
        }
    }
    Ok(())
}

fn read_be_u64(slice: Option<&[u8]>) -> Result<u64, FastlaneError> {
    let bytes = slice.ok_or_else(|| FastlaneError::PlistError {
        message: "unexpected EOF reading u64".to_string(),
    })?;
    if bytes.len() != 8 {
        return Err(FastlaneError::PlistError {
            message: format!("expected 8 bytes for u64, got {}", bytes.len()),
        });
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(bytes);
    Ok(u64::from_be_bytes(arr))
}

fn read_be_uint(bytes: &[u8]) -> Result<u64, FastlaneError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(FastlaneError::PlistError {
            message: format!("invalid unsigned int byte width: {}", bytes.len()),
        });
    }
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | (b as u64);
    }
    Ok(acc)
}

fn write_be_uint(val: u64, width: usize, out: &mut Vec<u8>) {
    let be = val.to_be_bytes();
    let start = 8usize.saturating_sub(width);
    if let Some(slice) = be.get(start..) {
        out.extend_from_slice(slice);
    }
}

fn format_unix_iso8601(unix_secs: i64) -> String {
    let secs_per_day = 86_400i64;
    let days = unix_secs.div_euclid(secs_per_day);
    let rem = unix_secs.rem_euclid(secs_per_day);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn parse_iso8601_unix(s: &str) -> Option<i64> {
    let trimmed = s.trim().strip_suffix('Z')?;
    let (date_part, time_part) = trimmed.split_once('T')?;
    let mut dp = date_part.split('-');
    let year = dp.next()?.parse::<i64>().ok()?;
    let month = dp.next()?.parse::<i64>().ok()?;
    let day = dp.next()?.parse::<i64>().ok()?;
    let mut tp = time_part.split(':');
    let hour = tp.next()?.parse::<i64>().ok()?;
    let minute = tp.next()?.parse::<i64>().ok()?;
    let second = tp.next()?.parse::<i64>().ok()?;

    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

use crate::error::FastlaneError;
use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::inflate::decompress_to_vec_with_limit;
use std::collections::BTreeMap;

const LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Default maximum total uncompressed bytes allowed when inspecting a mobile archive (32 MiB).
pub const DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum entries in a ZIP archive to guard against file-count bombs.
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 20_000;
/// Default maximum suspicious compression ratio allowed when inflated entry > 64 KiB.
pub const DEFAULT_MAX_COMPRESSION_RATIO: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipLimits {
    pub max_total_uncompressed_bytes: usize,
    pub max_entry_uncompressed_bytes: usize,
    pub max_entries: usize,
    pub max_compression_ratio: usize,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_total_uncompressed_bytes: DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES,
            max_entry_uncompressed_bytes: DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES,
            max_entries: DEFAULT_MAX_ARCHIVE_ENTRIES,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryMeta {
    pub name: String,
    pub method: u16,
    pub crc32: u32,
    pub compressed_size: usize,
    pub uncompressed_size: usize,
    pub local_header_offset: usize,
}

/// Safe pure-Rust ZIP reader with strict path-traversal and ZIP-bomb defenses.
pub struct SafeZipArchive<'a> {
    data: &'a [u8],
    limits: ZipLimits,
    central_dir_offset: usize,
    entries: Vec<ZipEntryMeta>,
    by_name: BTreeMap<String, usize>,
    total_declared_uncompressed: usize,
}

impl<'a> SafeZipArchive<'a> {
    pub fn open(data: &'a [u8], limits: ZipLimits) -> Result<Self, FastlaneError> {
        if data.len() < 22 {
            return Err(FastlaneError::ArchiveError {
                message: "archive too short to be a valid ZIP file".to_string(),
            });
        }

        let eocd_pos = find_eocd(data).ok_or_else(|| FastlaneError::ArchiveError {
            message: "corrupt ZIP archive: End of Central Directory (EOCD) not found".to_string(),
        })?;

        let disk_no = read_u16_le(data, eocd_pos + 4)?;
        let cd_disk = read_u16_le(data, eocd_pos + 6)?;
        if disk_no != 0 || cd_disk != 0 {
            return Err(FastlaneError::ArchiveError {
                message: "multi-disk ZIP archives are not supported".to_string(),
            });
        }
        let total_entries = read_u16_le(data, eocd_pos + 10)? as usize;
        let cd_size = read_u32_le(data, eocd_pos + 12)? as usize;
        let cd_offset = read_u32_le(data, eocd_pos + 16)? as usize;

        if total_entries > limits.max_entries {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "ZIP bomb rejected: entry count {total_entries} exceeds limit {}",
                    limits.max_entries
                ),
            });
        }

        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "corrupt ZIP central directory bounds overflow".to_string(),
            })?;
        if cd_end > eocd_pos {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "corrupt ZIP central directory range {cd_offset}..{cd_end} exceeds EOCD at {eocd_pos}"
                ),
            });
        }

        let mut entries = Vec::with_capacity(total_entries);
        let mut by_name = BTreeMap::new();
        let mut cursor = cd_offset;
        let mut total_declared_uncompressed = 0usize;

        for _ in 0..total_entries {
            if cursor.checked_add(46).is_none_or(|end| end > cd_end) {
                return Err(FastlaneError::ArchiveError {
                    message: "truncated ZIP central directory entry".to_string(),
                });
            }
            let sig = read_u32_le(data, cursor)?;
            if sig != CENTRAL_DIR_HEADER_SIG {
                return Err(FastlaneError::ArchiveError {
                    message: format!("invalid ZIP central directory signature 0x{sig:08x}"),
                });
            }
            let flags = read_u16_le(data, cursor + 8)?;
            if (flags & 0x0001) != 0 {
                return Err(FastlaneError::ArchiveError {
                    message: "encrypted ZIP entries are not supported".to_string(),
                });
            }
            let method = read_u16_le(data, cursor + 10)?;
            let crc32 = read_u32_le(data, cursor + 16)?;
            let compressed_size = read_u32_le(data, cursor + 20)? as usize;
            let uncompressed_size = read_u32_le(data, cursor + 24)? as usize;
            let name_len = read_u16_le(data, cursor + 28)? as usize;
            let extra_len = read_u16_le(data, cursor + 30)? as usize;
            let comment_len = read_u16_le(data, cursor + 32)? as usize;
            let local_header_offset = read_u32_le(data, cursor + 42)? as usize;

            let name_start = cursor + 46;
            let name_end =
                name_start
                    .checked_add(name_len)
                    .ok_or_else(|| FastlaneError::ArchiveError {
                        message: "ZIP entry filename length overflow".to_string(),
                    })?;
            let next_cursor = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "ZIP central directory header size overflow".to_string(),
                })?;
            if next_cursor > cd_end {
                return Err(FastlaneError::ArchiveError {
                    message: "ZIP central directory entry extends past central directory"
                        .to_string(),
                });
            }

            let name_bytes =
                data.get(name_start..name_end)
                    .ok_or_else(|| FastlaneError::ArchiveError {
                        message: "ZIP entry name slice out of bounds".to_string(),
                    })?;
            let name = std::str::from_utf8(name_bytes)
                .map_err(|e| FastlaneError::ArchiveError {
                    message: format!("ZIP entry filename is not valid UTF-8: {e}"),
                })?
                .to_string();

            validate_entry_path(&name)?;

            if uncompressed_size > limits.max_entry_uncompressed_bytes {
                return Err(FastlaneError::ArchiveError {
                    message: format!(
                        "ZIP bomb rejected: entry '{name}' declares uncompressed size {uncompressed_size} bytes (limit {})",
                        limits.max_entry_uncompressed_bytes
                    ),
                });
            }
            total_declared_uncompressed = total_declared_uncompressed
                .checked_add(uncompressed_size)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: "ZIP bomb rejected: total uncompressed size overflow".to_string(),
                })?;
            if total_declared_uncompressed > limits.max_total_uncompressed_bytes {
                return Err(FastlaneError::ArchiveError {
                    message: format!(
                        "ZIP bomb rejected: total declared uncompressed size {total_declared_uncompressed} exceeds cap {} bytes",
                        limits.max_total_uncompressed_bytes
                    ),
                });
            }
            check_compression_ratio(&name, compressed_size, uncompressed_size, &limits)?;

            let idx = entries.len();
            if by_name.insert(name.clone(), idx).is_some() {
                return Err(FastlaneError::ArchiveError {
                    message: format!("duplicate ZIP entry path rejected: '{name}'"),
                });
            }
            entries.push(ZipEntryMeta {
                name,
                method,
                crc32,
                compressed_size,
                uncompressed_size,
                local_header_offset,
            });
            cursor = next_cursor;
        }

        Ok(Self {
            data,
            limits,
            central_dir_offset: cd_offset,
            entries,
            by_name,
            total_declared_uncompressed,
        })
    }

    pub fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    pub fn central_dir_offset(&self) -> usize {
        self.central_dir_offset
    }

    pub fn total_declared_uncompressed(&self) -> usize {
        self.total_declared_uncompressed
    }

    pub fn raw_bytes(&self) -> &'a [u8] {
        self.data
    }

    pub fn contains(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    pub fn read_entry(&self, name: &str) -> Result<Vec<u8>, FastlaneError> {
        let &idx = self
            .by_name
            .get(name)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: format!("ZIP entry not found: '{name}'"),
            })?;
        let meta = self
            .entries
            .get(idx)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: format!("ZIP entry index {idx} out of range"),
            })?;
        self.read_entry_meta(meta)
    }

    pub fn read_entry_meta(&self, meta: &ZipEntryMeta) -> Result<Vec<u8>, FastlaneError> {
        let off = meta.local_header_offset;
        if off.checked_add(30).is_none_or(|end| end > self.data.len()) {
            return Err(FastlaneError::ArchiveError {
                message: format!("truncated local file header for '{}'", meta.name),
            });
        }
        let sig = read_u32_le(self.data, off)?;
        if sig != LOCAL_FILE_HEADER_SIG {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "invalid local file header signature 0x{sig:08x} for '{}'",
                    meta.name
                ),
            });
        }
        let local_name_len = read_u16_le(self.data, off + 26)? as usize;
        let local_extra_len = read_u16_le(self.data, off + 28)? as usize;
        let data_start = off
            .checked_add(30)
            .and_then(|v| v.checked_add(local_name_len))
            .and_then(|v| v.checked_add(local_extra_len))
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: format!("local header offset overflow for '{}'", meta.name),
            })?;
        let data_end = data_start
            .checked_add(meta.compressed_size)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: format!("compressed slice overflow for '{}'", meta.name),
            })?;
        let compressed =
            self.data
                .get(data_start..data_end)
                .ok_or_else(|| FastlaneError::ArchiveError {
                    message: format!("compressed data out of bounds for '{}'", meta.name),
                })?;

        let decompressed = match meta.method {
            METHOD_STORED => {
                if compressed.len() > self.limits.max_entry_uncompressed_bytes {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "ZIP bomb rejected: stored entry '{}' exceeds cap",
                            meta.name
                        ),
                    });
                }
                compressed.to_vec()
            }
            METHOD_DEFLATE => {
                let hard_cap = self.limits.max_entry_uncompressed_bytes;
                let out = decompress_to_vec_with_limit(compressed, hard_cap).map_err(|e| {
                    FastlaneError::ArchiveError {
                        message: format!(
                            "ZIP inflate failed (or exceeded {hard_cap}-byte cap) for '{}': {e:?}",
                            meta.name
                        ),
                    }
                })?;
                check_compression_ratio(&meta.name, compressed.len(), out.len(), &self.limits)?;
                out
            }
            other => {
                return Err(FastlaneError::ArchiveError {
                    message: format!(
                        "unsupported ZIP compression method {other} for '{}'",
                        meta.name
                    ),
                });
            }
        };

        if decompressed.len() != meta.uncompressed_size {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "ZIP size mismatch for '{}': declared {} bytes, inflated {} bytes",
                    meta.name,
                    meta.uncompressed_size,
                    decompressed.len()
                ),
            });
        }

        let actual_crc = crc32_ieee(&decompressed);
        if actual_crc != meta.crc32 {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "ZIP CRC-32 mismatch for '{}': expected 0x{:08x}, got 0x{:08x}",
                    meta.name, meta.crc32, actual_crc
                ),
            });
        }

        Ok(decompressed)
    }
}

/// Deterministic pure-Rust ZIP builder supporting Stored and Deflate entries.
#[derive(Debug, Default)]
pub struct ZipWriter {
    entries: Vec<(String, Vec<u8>, bool)>,
    apk_sig_block_v2: bool,
    apk_sig_block_v3: bool,
    raw_apk_sig_block: Option<Vec<u8>>,
}

impl ZipWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_stored(&mut self, name: impl Into<String>, content: &[u8]) {
        self.entries.push((name.into(), content.to_vec(), false));
    }

    pub fn add_deflated(&mut self, name: impl Into<String>, content: &[u8]) {
        self.entries.push((name.into(), content.to_vec(), true));
    }

    /// Include an APK Signing Block v2 magic trailer (`APK Sig Block 42`) immediately before the Central Directory.
    pub fn with_apk_sig_block_v2(mut self, enabled: bool) -> Self {
        self.apk_sig_block_v2 = enabled;
        self
    }

    /// Include an APK Signing Block v3 scheme (`0xf05368c0`) immediately before the Central Directory.
    pub fn with_apk_sig_block_v3(mut self, enabled: bool) -> Self {
        self.apk_sig_block_v3 = enabled;
        self
    }

    /// Include an explicit raw byte block immediately before the Central Directory (for malformed signing-block tests).
    pub fn with_raw_apk_sig_block(mut self, raw: Vec<u8>) -> Self {
        self.raw_apk_sig_block = Some(raw);
        self
    }

    pub fn finish(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd_records: Vec<(String, u16, u32, u32, u32, u32)> = Vec::new();

        for (name, raw, use_deflate) in &self.entries {
            let offset = out.len() as u32;
            let crc = crc32_ieee(raw);
            let (method, payload) = if *use_deflate {
                (METHOD_DEFLATE, compress_to_vec(raw, 6))
            } else {
                (METHOD_STORED, raw.clone())
            };
            let comp_len = payload.len() as u32;
            let uncomp_len = raw.len() as u32;
            let name_bytes = name.as_bytes();

            // Local file header
            out.extend_from_slice(&LOCAL_FILE_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&payload);

            cd_records.push((name.clone(), method, crc, comp_len, uncomp_len, offset));
        }

        if let Some(ref raw_block) = self.raw_apk_sig_block {
            out.extend_from_slice(raw_block);
        } else if self.apk_sig_block_v2 || self.apk_sig_block_v3 {
            // Valid APK Signing Block v2/v3 structure right before Central Directory:
            // [size_of_block: u64][id-value pairs...][size_of_block: u64]["APK Sig Block 42"]
            let mut pairs = Vec::new();
            if self.apk_sig_block_v2 {
                let pair_payload = [0x01u8, 0x02, 0x03, 0x04];
                let pair_len = (4 + pair_payload.len()) as u64;
                pairs.extend_from_slice(&pair_len.to_le_bytes());
                pairs.extend_from_slice(&0x7109_871au32.to_le_bytes()); // APK Signature Scheme v2 ID
                pairs.extend_from_slice(&pair_payload);
            }
            if self.apk_sig_block_v3 {
                let pair_payload = [0x05u8, 0x06, 0x07, 0x08];
                let pair_len = (4 + pair_payload.len()) as u64;
                pairs.extend_from_slice(&pair_len.to_le_bytes());
                pairs.extend_from_slice(&0xf053_68c0u32.to_le_bytes()); // APK Signature Scheme v3 ID
                pairs.extend_from_slice(&pair_payload);
            }
            let block_inner_size = (pairs.len() as u64) + 8 + 16;
            out.extend_from_slice(&block_inner_size.to_le_bytes());
            out.extend_from_slice(&pairs);
            out.extend_from_slice(&block_inner_size.to_le_bytes());
            out.extend_from_slice(b"APK Sig Block 42");
        }

        let cd_offset = out.len() as u32;
        for (name, method, crc, comp_len, uncomp_len, local_off) in &cd_records {
            let name_bytes = name.as_bytes();
            out.extend_from_slice(&CENTRAL_DIR_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(&0u16.to_le_bytes()); // comment len
            out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            out.extend_from_slice(&local_off.to_le_bytes());
            out.extend_from_slice(name_bytes);
        }

        let cd_size = (out.len() as u32).saturating_sub(cd_offset);
        let count = cd_records.len() as u16;
        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        out
    }
}

pub fn validate_entry_path(name: &str) -> Result<(), FastlaneError> {
    if name.is_empty() {
        return Err(FastlaneError::ArchiveError {
            message: "empty ZIP entry path rejected".to_string(),
        });
    }
    if name.contains('\0') {
        return Err(FastlaneError::ArchiveError {
            message: "path traversal rejected: NUL byte in ZIP entry name".to_string(),
        });
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(FastlaneError::ArchiveError {
            message: format!("path traversal rejected: absolute ZIP entry path '{name}'"),
        });
    }
    if name.len() >= 2 && name.as_bytes().get(1) == Some(&b':') {
        return Err(FastlaneError::ArchiveError {
            message: format!("path traversal rejected: drive-prefixed ZIP entry path '{name}'"),
        });
    }
    for segment in name.split(['/', '\\']) {
        if segment == ".." {
            return Err(FastlaneError::ArchiveError {
                message: format!("path traversal rejected: parent segment '..' in '{name}'"),
            });
        }
    }
    Ok(())
}

fn check_compression_ratio(
    name: &str,
    compressed_size: usize,
    uncompressed_size: usize,
    limits: &ZipLimits,
) -> Result<(), FastlaneError> {
    if uncompressed_size > 64 * 1024 && limits.max_compression_ratio > 0 {
        let denom = compressed_size.max(1);
        let ratio = uncompressed_size / denom;
        if ratio > limits.max_compression_ratio {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "ZIP bomb rejected: entry '{name}' compression ratio {ratio}x exceeds limit {}x",
                    limits.max_compression_ratio
                ),
            });
        }
    }
    Ok(())
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    let min_pos = data.len().saturating_sub(22 + 65_535);
    let max_pos = data.len().checked_sub(22)?;
    let mut pos = max_pos;
    loop {
        if read_u32_le(data, pos).ok() == Some(EOCD_SIG) {
            let comment_len = read_u16_le(data, pos + 20).ok()? as usize;
            if pos + 22 + comment_len == data.len() {
                return Some(pos);
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    None
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, FastlaneError> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading u16 at offset {offset}"),
        })?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(slice);
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, FastlaneError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading u32 at offset {offset}"),
        })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_le_bytes(arr))
}

pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

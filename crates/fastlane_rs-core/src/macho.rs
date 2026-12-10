//! Pure-Rust Mach-O 64-bit / 32-bit / Universal FAT binary parser and
//! `.ipa` ↔ `.dSYM.zip` `LC_UUID` symbol-matching verifier.
//!
//! Supports:
//! - Thin 64-bit (`MH_MAGIC_64` / `MH_CIGAM_64`) and 32-bit (`MH_MAGIC` / `MH_CIGAM`) Mach-O binaries
//! - Universal FAT 32-bit (`FAT_MAGIC` / `FAT_CIGAM`) and 64-bit (`FAT_MAGIC_64` / `FAT_CIGAM_64`) archives
//! - Load commands:
//!   - `LC_UUID` (`0x1b`) -> RFC 4122 uppercase hyphenated UUID
//!   - `LC_BUILD_VERSION` (`0x32`) -> platform (`IOS`, `MACOS`, `TVOS`, `WATCHOS`, `MACCATALYST`, `VISIONOS`, simulators), `minos`, `sdk`, build tools
//!   - `LC_VERSION_MIN_IPHONEOS` (`0x25`) / `LC_VERSION_MIN_MACOSX` (`0x24`) / `LC_VERSION_MIN_TVOS` (`0x2f`) / `LC_VERSION_MIN_WATCHOS` (`0x30`)
//!   - `LC_ENCRYPTION_INFO_64` (`0x2c`) & `LC_ENCRYPTION_INFO` (`0x21`) -> FairPlay encryption detection
//!   - `LC_CODE_SIGNATURE` (`0x1d`) -> embedded signature presence & range
//! - Offline `.ipa` ↔ `.dSYM.zip` verification: verifies main executable and embedded
//!   `PlugIns/*.appex` / `Frameworks/*.framework` Mach-O `LC_UUID`s match accompanying DWARF `.dSYM`
//!   binaries per architecture (`arm64`, `arm64e`, `x86_64`, etc.) before uploading crash symbols
//!   to Sentry, Firebase Crashlytics, or App Store Connect.

use crate::bplist::parse_plist_bytes;
use crate::error::FastlaneError;
use crate::match_vault::PlistValue;
use crate::zip::{SafeZipArchive, ZipLimits};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

// Mach-O magic constants
pub const MH_MAGIC: u32 = 0xfeed_face;
pub const MH_CIGAM: u32 = 0xcefa_edfe;
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_CIGAM_64: u32 = 0xcffa_edfe;
pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_CIGAM: u32 = 0xbeba_feca;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
pub const FAT_CIGAM_64: u32 = 0xbfba_feca;

// Mach-O CPU types
pub const CPU_TYPE_X86: u32 = 7;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM: u32 = 12;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;

// Mach-O file types
pub const MH_OBJECT: u32 = 1;
pub const MH_EXECUTE: u32 = 2;
pub const MH_DYLIB: u32 = 6;
pub const MH_BUNDLE: u32 = 8;
pub const MH_DSYM: u32 = 10;

// Mach-O header flags
pub const MH_PIE: u32 = 0x0020_0000;
pub const MH_TWOLEVEL: u32 = 0x0000_0080;

// Load command identifiers
pub const LC_UUID: u32 = 0x0000_001b;
pub const LC_CODE_SIGNATURE: u32 = 0x0000_001d;
pub const LC_ENCRYPTION_INFO: u32 = 0x0000_0021;
pub const LC_VERSION_MIN_MACOSX: u32 = 0x0000_0024;
pub const LC_VERSION_MIN_IPHONEOS: u32 = 0x0000_0025;
pub const LC_ENCRYPTION_INFO_64: u32 = 0x0000_002c;
pub const LC_VERSION_MIN_TVOS: u32 = 0x0000_002f;
pub const LC_VERSION_MIN_WATCHOS: u32 = 0x0000_0030;
pub const LC_BUILD_VERSION: u32 = 0x0000_0032;

// Safety bounds
pub const MAX_FAT_SLICES: usize = 64;
pub const MAX_LOAD_COMMANDS: usize = 4096;
pub const MAX_BUILD_TOOLS: usize = 128;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MachoKind {
    Thin,
    Fat,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MachoFileType {
    Object,
    Execute,
    Dylib,
    Bundle,
    Dsym,
    Other(u32),
}

impl MachoFileType {
    pub fn from_raw(v: u32) -> Self {
        match v {
            MH_OBJECT => Self::Object,
            MH_EXECUTE => Self::Execute,
            MH_DYLIB => Self::Dylib,
            MH_BUNDLE => Self::Bundle,
            MH_DSYM => Self::Dsym,
            other => Self::Other(other),
        }
    }

    pub fn to_raw(self) -> u32 {
        match self {
            Self::Object => MH_OBJECT,
            Self::Execute => MH_EXECUTE,
            Self::Dylib => MH_DYLIB,
            Self::Bundle => MH_BUNDLE,
            Self::Dsym => MH_DSYM,
            Self::Other(n) => n,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoBuildTool {
    pub tool: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoBuildVersion {
    pub platform: String,
    pub minos: String,
    pub sdk: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<MachoBuildTool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoEncryptionInfo {
    pub cryptoff: u32,
    pub cryptsize: u32,
    pub cryptid: u32,
    pub is_encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoCodeSignatureInfo {
    pub dataoff: u32,
    pub datasize: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoSliceInfo {
    pub arch: String,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub is_64bit: bool,
    pub is_little_endian: bool,
    pub filetype: MachoFileType,
    pub flags: u32,
    pub is_pie: bool,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<MachoBuildVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<MachoEncryptionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_signature: Option<MachoCodeSignatureInfo>,
    pub has_code_signature: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoBinaryInfo {
    pub kind: MachoKind,
    pub slices: Vec<MachoSliceInfo>,
}

impl MachoBinaryInfo {
    /// Deterministic sorted map of `arch -> UUID` for slices carrying `LC_UUID`.
    pub fn uuids_by_arch(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for s in &self.slices {
            if let Some(ref u) = s.uuid {
                map.insert(s.arch.clone(), u.clone());
            }
        }
        map
    }

    /// Deterministic sorted list of architectures present in this Mach-O binary.
    pub fn architectures(&self) -> Vec<String> {
        let set: BTreeSet<String> = self.slices.iter().map(|s| s.arch.clone()).collect();
        set.into_iter().collect()
    }
}

/// Format a 16-byte Mach-O `LC_UUID` into canonical uppercase hyphenated UUID format.
pub fn format_macho_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// Parse a canonical UUID string (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` or 32 hex chars) into 16 bytes.
pub fn parse_macho_uuid_str(raw: &str) -> Result<[u8; 16], FastlaneError> {
    let hex: String = raw.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(FastlaneError::ArchiveError {
            message: format!("invalid Mach-O UUID string '{raw}': expected 32 hex chars"),
        });
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = hex
            .get(i * 2..i * 2 + 2)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "Mach-O UUID slice error".to_string(),
            })?;
        *slot = u8::from_str_radix(pair, 16).map_err(|_| FastlaneError::ArchiveError {
            message: format!("invalid hex in Mach-O UUID '{raw}'"),
        })?;
    }
    Ok(out)
}

/// Format a packed Mach-O version `u32` (`XXXX.YY.ZZ`, where bits 31..16 = major, 15..8 = minor, 7..0 = patch).
pub fn format_macho_packed_version(packed: u32) -> String {
    let major = packed >> 16;
    let minor = (packed >> 8) & 0xff;
    let patch = packed & 0xff;
    format!("{major}.{minor}.{patch}")
}

/// Pack `(major, minor, patch)` into Mach-O's `XXXX.YY.ZZ` `u32` format.
pub fn pack_macho_version(major: u16, minor: u8, patch: u8) -> u32 {
    ((major as u32) << 16) | ((minor as u32) << 8) | (patch as u32)
}

/// Map Mach-O `(cputype, cpusubtype)` to Apple architecture name (`arm64`, `arm64e`, `x86_64`, `armv7`, `i386`).
pub fn macho_arch_name(cputype: u32, cpusubtype: u32) -> String {
    let sub = cpusubtype & 0x00ff_ffff;
    match cputype {
        CPU_TYPE_ARM64 => {
            if sub == 2 {
                "arm64e".to_string()
            } else {
                "arm64".to_string()
            }
        }
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        CPU_TYPE_ARM => match sub {
            11 => "armv7s".to_string(),
            9 => "armv7".to_string(),
            _ => "arm".to_string(),
        },
        CPU_TYPE_X86 => "i386".to_string(),
        other => format!("cpu_{other:#x}"),
    }
}

fn macho_platform_name(platform: u32) -> String {
    match platform {
        1 => "MACOS".to_string(),
        2 => "IOS".to_string(),
        3 => "TVOS".to_string(),
        4 => "WATCHOS".to_string(),
        5 => "BRIDGEOS".to_string(),
        6 => "MACCATALYST".to_string(),
        7 => "IOS_SIMULATOR".to_string(),
        8 => "TVOS_SIMULATOR".to_string(),
        9 => "WATCHOS_SIMULATOR".to_string(),
        10 => "DRIVERKIT".to_string(),
        11 => "VISIONOS".to_string(),
        12 => "VISIONOS_SIMULATOR".to_string(),
        other => format!("PLATFORM_{other}"),
    }
}

fn macho_tool_name(tool: u32) -> String {
    match tool {
        1 => "CLANG".to_string(),
        2 => "SWIFT".to_string(),
        3 => "LD".to_string(),
        4 => "LLD".to_string(),
        other => format!("TOOL_{other}"),
    }
}

/// Parse a Mach-O file (Thin 32/64-bit or Universal FAT 32/64-bit) from disk.
pub fn parse_macho_file(path: &Path) -> Result<MachoBinaryInfo, FastlaneError> {
    let bytes = fs::read(path)?;
    parse_macho_bytes(&bytes)
}

/// Parse a Mach-O binary (Thin 32/64-bit or Universal FAT 32/64-bit) with all load commands.
pub fn parse_macho_bytes(bytes: &[u8]) -> Result<MachoBinaryInfo, FastlaneError> {
    if bytes.len() < 8 {
        return Err(FastlaneError::ArchiveError {
            message: "Mach-O binary too short (< 8 bytes)".to_string(),
        });
    }
    let magic_be = read_be_u32(bytes, 0)?;

    // Check FAT / Universal headers first (big-endian on disk per Apple spec, also handle swapped)
    let is_fat_32_be = magic_be == FAT_MAGIC;
    let is_fat_64_be = magic_be == FAT_MAGIC_64;
    let is_fat_32_le = magic_be == FAT_CIGAM;
    let is_fat_64_le = magic_be == FAT_CIGAM_64;

    if is_fat_32_be || is_fat_64_be || is_fat_32_le || is_fat_64_le {
        let is_be = is_fat_32_be || is_fat_64_be;
        let is_fat_64 = is_fat_64_be || is_fat_64_le;
        let stride = if is_fat_64 { 32usize } else { 20usize };
        let nfat = read_u32_endian(bytes, 4, !is_be)? as usize;
        if nfat == 0 || nfat > MAX_FAT_SLICES {
            return Err(FastlaneError::ArchiveError {
                message: format!("invalid Mach-O FAT slice count: {nfat}"),
            });
        }
        let header_bytes = 8usize
            .checked_add(nfat.saturating_mul(stride))
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: "Mach-O FAT header size overflow".to_string(),
            })?;
        if header_bytes > bytes.len() {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "Mach-O FAT header truncated (need {header_bytes} bytes, got {})",
                    bytes.len()
                ),
            });
        }

        let mut slices = Vec::with_capacity(nfat);
        for i in 0..nfat {
            let entry_off = 8 + i * stride;
            let (slice_off, slice_size) = if is_fat_64 {
                let off = read_u64_endian(bytes, entry_off + 8, !is_be)?;
                let sz = read_u64_endian(bytes, entry_off + 16, !is_be)?;
                (
                    usize::try_from(off).map_err(|_| FastlaneError::ArchiveError {
                        message: "Mach-O FAT64 slice offset overflow".to_string(),
                    })?,
                    usize::try_from(sz).map_err(|_| FastlaneError::ArchiveError {
                        message: "Mach-O FAT64 slice size overflow".to_string(),
                    })?,
                )
            } else {
                let off = read_u32_endian(bytes, entry_off + 8, !is_be)? as usize;
                let sz = read_u32_endian(bytes, entry_off + 12, !is_be)? as usize;
                (off, sz)
            };

            let slice_end =
                slice_off
                    .checked_add(slice_size)
                    .ok_or_else(|| FastlaneError::ArchiveError {
                        message: format!("Mach-O FAT slice {i} range overflow"),
                    })?;
            let slice_bytes =
                bytes
                    .get(slice_off..slice_end)
                    .ok_or_else(|| FastlaneError::ArchiveError {
                        message: format!(
                            "Mach-O FAT slice {i} out of bounds ({slice_off}..{slice_end} > {})",
                            bytes.len()
                        ),
                    })?;
            slices.push(parse_thin_slice(slice_bytes)?);
        }

        // Keep deterministic ordering by architecture name
        slices.sort_by(|a, b| a.arch.cmp(&b.arch));
        return Ok(MachoBinaryInfo {
            kind: MachoKind::Fat,
            slices,
        });
    }

    let slice = parse_thin_slice(bytes)?;
    Ok(MachoBinaryInfo {
        kind: MachoKind::Thin,
        slices: vec![slice],
    })
}

fn parse_thin_slice(bytes: &[u8]) -> Result<MachoSliceInfo, FastlaneError> {
    if bytes.len() < 28 {
        return Err(FastlaneError::ArchiveError {
            message: format!("Mach-O thin header truncated ({} < 28 bytes)", bytes.len()),
        });
    }
    let magic_be = read_be_u32(bytes, 0)?;
    let (is_64bit, is_le) = match magic_be {
        MH_MAGIC => (false, false),
        MH_MAGIC_64 => (true, false),
        MH_CIGAM => (false, true),
        MH_CIGAM_64 => (true, true),
        other => {
            return Err(FastlaneError::ArchiveError {
                message: format!("unrecognized Mach-O magic 0x{other:08x}"),
            });
        }
    };

    let header_size = if is_64bit { 32usize } else { 28usize };
    if bytes.len() < header_size {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "Mach-O 64-bit header truncated ({} < {header_size} bytes)",
                bytes.len()
            ),
        });
    }

    let cputype = read_u32_endian(bytes, 4, is_le)?;
    let cpusubtype = read_u32_endian(bytes, 8, is_le)?;
    let filetype = MachoFileType::from_raw(read_u32_endian(bytes, 12, is_le)?);
    let ncmds = read_u32_endian(bytes, 16, is_le)?;
    let sizeofcmds = read_u32_endian(bytes, 20, is_le)?;
    let flags = read_u32_endian(bytes, 24, is_le)?;

    if (ncmds as usize) > MAX_LOAD_COMMANDS {
        return Err(FastlaneError::ArchiveError {
            message: format!("Mach-O load command count ({ncmds}) exceeds max {MAX_LOAD_COMMANDS}"),
        });
    }

    let cmds_end = header_size
        .checked_add(sizeofcmds as usize)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "Mach-O sizeofcmds overflow".to_string(),
        })?;
    if cmds_end > bytes.len() {
        return Err(FastlaneError::ArchiveError {
            message: format!(
                "Mach-O load commands extend beyond binary ({cmds_end} > {})",
                bytes.len()
            ),
        });
    }

    let mut uuid = None;
    let mut build_version = None;
    let mut encryption = None;
    let mut code_signature = None;

    let mut cursor = header_size;
    for idx in 0..(ncmds as usize) {
        if cursor + 8 > cmds_end {
            return Err(FastlaneError::ArchiveError {
                message: format!("Mach-O load command #{idx} truncated at offset {cursor}"),
            });
        }
        let cmd = read_u32_endian(bytes, cursor, is_le)?;
        let cmdsize = read_u32_endian(bytes, cursor + 4, is_le)? as usize;
        if cmdsize < 8 {
            return Err(FastlaneError::ArchiveError {
                message: format!("Mach-O load command #{idx} has invalid cmdsize {cmdsize} (< 8)"),
            });
        }
        let next = cursor
            .checked_add(cmdsize)
            .ok_or_else(|| FastlaneError::ArchiveError {
                message: format!("Mach-O load command #{idx} cmdsize overflow"),
            })?;
        if next > cmds_end {
            return Err(FastlaneError::ArchiveError {
                message: format!(
                    "Mach-O load command #{idx} (cmd=0x{cmd:x}, size={cmdsize}) exceeds sizeofcmds ({cmds_end})"
                ),
            });
        }

        let cmd_bytes = &bytes[cursor..next];
        match cmd {
            LC_UUID => {
                if cmd_bytes.len() < 24 {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "LC_UUID load command too short ({} < 24 bytes)",
                            cmd_bytes.len()
                        ),
                    });
                }
                let mut raw_uuid = [0u8; 16];
                raw_uuid.copy_from_slice(&cmd_bytes[8..24]);
                uuid = Some(format_macho_uuid(&raw_uuid));
            }
            LC_BUILD_VERSION => {
                if cmd_bytes.len() < 24 {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "LC_BUILD_VERSION load command too short ({} < 24 bytes)",
                            cmd_bytes.len()
                        ),
                    });
                }
                let platform = read_u32_endian(cmd_bytes, 8, is_le)?;
                let minos = read_u32_endian(cmd_bytes, 12, is_le)?;
                let sdk = read_u32_endian(cmd_bytes, 16, is_le)?;
                let ntools = read_u32_endian(cmd_bytes, 20, is_le)? as usize;
                if ntools > MAX_BUILD_TOOLS {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "LC_BUILD_VERSION ntools ({ntools}) exceeds max {MAX_BUILD_TOOLS}"
                        ),
                    });
                }
                let required = 24usize
                    .checked_add(ntools.saturating_mul(8))
                    .ok_or_else(|| FastlaneError::ArchiveError {
                        message: "LC_BUILD_VERSION tools size overflow".to_string(),
                    })?;
                if required > cmd_bytes.len() {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "LC_BUILD_VERSION tools truncated (need {required}, got {})",
                            cmd_bytes.len()
                        ),
                    });
                }
                let mut tools = Vec::with_capacity(ntools);
                for t in 0..ntools {
                    let toff = 24 + t * 8;
                    let tool_id = read_u32_endian(cmd_bytes, toff, is_le)?;
                    let tool_ver = read_u32_endian(cmd_bytes, toff + 4, is_le)?;
                    tools.push(MachoBuildTool {
                        tool: macho_tool_name(tool_id),
                        version: format_macho_packed_version(tool_ver),
                    });
                }
                build_version = Some(MachoBuildVersion {
                    platform: macho_platform_name(platform),
                    minos: format_macho_packed_version(minos),
                    sdk: format_macho_packed_version(sdk),
                    tools,
                });
            }
            LC_VERSION_MIN_IPHONEOS
            | LC_VERSION_MIN_MACOSX
            | LC_VERSION_MIN_TVOS
            | LC_VERSION_MIN_WATCHOS => {
                if build_version.is_none() && cmd_bytes.len() >= 16 {
                    let minos = read_u32_endian(cmd_bytes, 8, is_le)?;
                    let sdk = read_u32_endian(cmd_bytes, 12, is_le)?;
                    let platform = match cmd {
                        LC_VERSION_MIN_MACOSX => "MACOS",
                        LC_VERSION_MIN_IPHONEOS => "IOS",
                        LC_VERSION_MIN_TVOS => "TVOS",
                        LC_VERSION_MIN_WATCHOS => "WATCHOS",
                        _ => "UNKNOWN",
                    };
                    build_version = Some(MachoBuildVersion {
                        platform: platform.to_string(),
                        minos: format_macho_packed_version(minos),
                        sdk: format_macho_packed_version(sdk),
                        tools: Vec::new(),
                    });
                }
            }
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 => {
                let min_len = if cmd == LC_ENCRYPTION_INFO_64 { 24 } else { 20 };
                if cmd_bytes.len() < min_len {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "LC_ENCRYPTION_INFO load command too short ({} < {min_len} bytes)",
                            cmd_bytes.len()
                        ),
                    });
                }
                let cryptoff = read_u32_endian(cmd_bytes, 8, is_le)?;
                let cryptsize = read_u32_endian(cmd_bytes, 12, is_le)?;
                let cryptid = read_u32_endian(cmd_bytes, 16, is_le)?;
                encryption = Some(MachoEncryptionInfo {
                    cryptoff,
                    cryptsize,
                    cryptid,
                    is_encrypted: cryptid != 0,
                });
            }
            LC_CODE_SIGNATURE => {
                if cmd_bytes.len() < 16 {
                    return Err(FastlaneError::ArchiveError {
                        message: format!(
                            "LC_CODE_SIGNATURE load command too short ({} < 16 bytes)",
                            cmd_bytes.len()
                        ),
                    });
                }
                let dataoff = read_u32_endian(cmd_bytes, 8, is_le)?;
                let datasize = read_u32_endian(cmd_bytes, 12, is_le)?;
                code_signature = Some(MachoCodeSignatureInfo { dataoff, datasize });
            }
            _ => {}
        }

        cursor = next;
    }

    Ok(MachoSliceInfo {
        arch: macho_arch_name(cputype, cpusubtype),
        cputype,
        cpusubtype,
        is_64bit,
        is_little_endian: is_le,
        filetype,
        flags,
        is_pie: (flags & MH_PIE) != 0,
        ncmds,
        sizeofcmds,
        uuid,
        build_version,
        encryption,
        has_code_signature: code_signature.is_some(),
        code_signature,
    })
}

// ---------------------------------------------------------------------------
// Authentic Mach-O 64-bit & FAT Universal Binary Builders
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct MachoBuildVersionSpec {
    pub platform_id: u32,
    pub minos: (u16, u8, u8),
    pub sdk: (u16, u8, u8),
    pub tools: Vec<(u32, (u16, u8, u8))>,
}

#[derive(Debug, Clone)]
pub struct MachoSliceSpec {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: MachoFileType,
    pub flags: u32,
    pub uuid: Option<[u8; 16]>,
    pub build_version: Option<MachoBuildVersionSpec>,
    pub encryption: Option<(u32, u32, u32)>,
    pub code_signature: Option<(u32, u32)>,
}

impl Default for MachoSliceSpec {
    fn default() -> Self {
        Self {
            cputype: CPU_TYPE_ARM64,
            cpusubtype: 0,
            filetype: MachoFileType::Execute,
            flags: MH_TWOLEVEL | MH_PIE,
            uuid: None,
            build_version: None,
            encryption: None,
            code_signature: None,
        }
    }
}

/// Build an authentic little-endian 64-bit Thin Mach-O binary containing real load commands.
pub fn build_macho_64(spec: &MachoSliceSpec) -> Vec<u8> {
    let mut cmds = Vec::new();
    let mut ncmds = 0u32;

    if let Some(ref uuid) = spec.uuid {
        ncmds += 1;
        cmds.extend_from_slice(&LC_UUID.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(uuid);
    }

    if let Some(ref bv) = spec.build_version {
        ncmds += 1;
        let cmdsize = (24 + bv.tools.len() * 8) as u32;
        cmds.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        cmds.extend_from_slice(&cmdsize.to_le_bytes());
        cmds.extend_from_slice(&bv.platform_id.to_le_bytes());
        cmds.extend_from_slice(
            &pack_macho_version(bv.minos.0, bv.minos.1, bv.minos.2).to_le_bytes(),
        );
        cmds.extend_from_slice(&pack_macho_version(bv.sdk.0, bv.sdk.1, bv.sdk.2).to_le_bytes());
        cmds.extend_from_slice(&(bv.tools.len() as u32).to_le_bytes());
        for &(tool_id, ver) in &bv.tools {
            cmds.extend_from_slice(&tool_id.to_le_bytes());
            cmds.extend_from_slice(&pack_macho_version(ver.0, ver.1, ver.2).to_le_bytes());
        }
    }

    if let Some((cryptoff, cryptsize, cryptid)) = spec.encryption {
        ncmds += 1;
        cmds.extend_from_slice(&LC_ENCRYPTION_INFO_64.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&cryptoff.to_le_bytes());
        cmds.extend_from_slice(&cryptsize.to_le_bytes());
        cmds.extend_from_slice(&cryptid.to_le_bytes());
        cmds.extend_from_slice(&0u32.to_le_bytes()); // pad
    }

    if let Some((dataoff, datasize)) = spec.code_signature {
        ncmds += 1;
        cmds.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        cmds.extend_from_slice(&16u32.to_le_bytes());
        cmds.extend_from_slice(&dataoff.to_le_bytes());
        cmds.extend_from_slice(&datasize.to_le_bytes());
    }

    let mut out = Vec::with_capacity(32 + cmds.len());
    out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    out.extend_from_slice(&spec.cputype.to_le_bytes());
    out.extend_from_slice(&spec.cpusubtype.to_le_bytes());
    out.extend_from_slice(&spec.filetype.to_raw().to_le_bytes());
    out.extend_from_slice(&ncmds.to_le_bytes());
    out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    out.extend_from_slice(&spec.flags.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.extend_from_slice(&cmds);
    out
}

/// Build an authentic Universal FAT Mach-O binary (`FAT_MAGIC`) containing full 64-bit slices.
pub fn build_macho_fat_from_slices(specs: &[MachoSliceSpec]) -> Vec<u8> {
    let encoded_slices: Vec<Vec<u8>> = specs.iter().map(build_macho_64).collect();
    let header_len = 8 + specs.len() * 20;
    let total_payload: usize = encoded_slices.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(header_len + total_payload);
    out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    out.extend_from_slice(&(specs.len() as u32).to_be_bytes());
    let mut offset = header_len as u32;
    for (spec, bytes) in specs.iter().zip(&encoded_slices) {
        out.extend_from_slice(&spec.cputype.to_be_bytes());
        out.extend_from_slice(&spec.cpusubtype.to_be_bytes());
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&14u32.to_be_bytes()); // align 2^14
        offset += bytes.len() as u32;
    }
    for bytes in encoded_slices {
        out.extend_from_slice(&bytes);
    }
    out
}

// ---------------------------------------------------------------------------
// `.dSYM.zip` Inspection & `.ipa` ↔ `.dSYM.zip` UUID Symbol-Matching Verifier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DsymBundleInspection {
    pub dsym_bundle_name: String,
    pub binary_name: String,
    pub dwarf_entry_path: String,
    pub bundle_identifier: Option<String>,
    pub short_version: Option<String>,
    pub build_version: Option<String>,
    pub macho: MachoBinaryInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DsymZipInspection {
    pub bundles: Vec<DsymBundleInspection>,
    pub total_uuids: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DsymMatchStatus {
    Matched,
    UuidMismatch,
    MissingArch,
    MissingDsym,
    MissingIpaUuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DsymUuidMismatch {
    pub arch: String,
    pub ipa_uuid: String,
    pub dsym_uuid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DsymBinaryMatch {
    pub binary_name: String,
    pub is_main_executable: bool,
    pub ipa_entry_path: String,
    pub dsym_entry_path: Option<String>,
    pub status: DsymMatchStatus,
    pub matched_arches: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_arches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatched_arches: Vec<DsymUuidMismatch>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DsymVerificationSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DsymVerificationIssue {
    pub severity: DsymVerificationSeverity,
    pub code: String,
    pub binary: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DsymVerificationReport {
    pub valid: bool,
    pub ready_for_symbol_upload: bool,
    pub total_binaries_checked: usize,
    pub total_slices_checked: usize,
    pub matched_slices: usize,
    pub matches: Vec<DsymBinaryMatch>,
    pub extra_dsym_binaries: Vec<String>,
    pub errors: Vec<DsymVerificationIssue>,
    pub warnings: Vec<DsymVerificationIssue>,
}

/// Inspect a `.dSYM.zip` archive and extract every DWARF Mach-O slice & `LC_UUID`.
pub fn inspect_dsym_zip_bytes(
    bytes: &[u8],
    limits: ZipLimits,
) -> Result<DsymZipInspection, FastlaneError> {
    let zip = SafeZipArchive::open(bytes, limits)?;
    let mut bundles = Vec::new();
    let mut total_uuids = 0usize;

    for entry in zip.entries() {
        // Match `<optional_prefix><Name>.dSYM/Contents/Resources/DWARF/<BinaryName>`
        let parts: Vec<&str> = entry.name.split('/').collect();
        let Some(dwarf_idx) = parts.iter().position(|p| *p == "DWARF") else {
            continue;
        };
        if dwarf_idx < 3 || dwarf_idx + 1 != parts.len() - 1 {
            continue;
        }
        if parts.get(dwarf_idx - 1).copied() != Some("Resources")
            || parts.get(dwarf_idx - 2).copied() != Some("Contents")
        {
            continue;
        }
        let dsym_dir = parts.get(dwarf_idx - 3).copied().unwrap_or("");
        if !dsym_dir.ends_with(".dSYM") {
            continue;
        }
        let binary_name = parts.get(dwarf_idx + 1).copied().unwrap_or("");
        if binary_name.is_empty() {
            continue;
        }

        let dwarf_bytes = zip.read_entry_meta(entry)?;
        let macho = parse_macho_bytes(&dwarf_bytes)?;
        total_uuids += macho.uuids_by_arch().len();

        // Optional sibling `Contents/Info.plist`
        let info_plist_path = format!("{}/Contents/Info.plist", parts[..=dwarf_idx - 3].join("/"));
        let (mut bundle_id, mut short_ver, mut build_ver) = (None, None, None);
        if zip.contains(&info_plist_path) {
            if let Ok(plist_raw) = zip.read_entry(&info_plist_path) {
                if let Ok((_, root)) = parse_plist_bytes(&plist_raw) {
                    if let Some(dict) = root.as_dict() {
                        bundle_id = dict
                            .get("CFBundleIdentifier")
                            .and_then(PlistValue::as_str)
                            .map(String::from);
                        short_ver = dict
                            .get("CFBundleShortVersionString")
                            .and_then(PlistValue::as_str)
                            .map(String::from);
                        build_ver = dict
                            .get("CFBundleVersion")
                            .and_then(PlistValue::as_str)
                            .map(String::from);
                    }
                }
            }
        }

        bundles.push(DsymBundleInspection {
            dsym_bundle_name: dsym_dir.to_string(),
            binary_name: binary_name.to_string(),
            dwarf_entry_path: entry.name.clone(),
            bundle_identifier: bundle_id,
            short_version: short_ver,
            build_version: build_ver,
            macho,
        });
    }

    bundles.sort_by(|a, b| a.binary_name.cmp(&b.binary_name));
    Ok(DsymZipInspection {
        bundles,
        total_uuids,
    })
}

/// Verify an `.ipa` archive's Mach-O `LC_UUID`s against an accompanying `.dSYM.zip` archive.
///
/// Checks the main `.app` executable as well as any embedded `PlugIns/*.appex` and
/// `Frameworks/*.framework` Mach-O executables discovered inside the `.ipa`.
pub fn verify_ipa_dsym_match_bytes(
    ipa_bytes: &[u8],
    dsym_zip_bytes: &[u8],
    limits: ZipLimits,
) -> Result<DsymVerificationReport, FastlaneError> {
    let ipa_zip = SafeZipArchive::open(ipa_bytes, limits)?;
    let dsym_info = inspect_dsym_zip_bytes(dsym_zip_bytes, limits)?;

    // Locate main app bundle `Payload/<App>.app/Info.plist`
    let main_info_entry = ipa_zip
        .entries()
        .iter()
        .find(|e| {
            let parts: Vec<&str> = e.name.split('/').collect();
            parts.len() == 3
                && parts.first().copied() == Some("Payload")
                && parts.get(1).is_some_and(|p| p.ends_with(".app"))
                && parts.get(2).copied() == Some("Info.plist")
        })
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "IPA archive missing Payload/<App>.app/Info.plist".to_string(),
        })?;
    let app_bundle = main_info_entry
        .name
        .split('/')
        .nth(1)
        .unwrap_or("App.app")
        .to_string();
    let app_prefix = format!("Payload/{app_bundle}/");

    let main_plist = ipa_zip.read_entry_meta(main_info_entry)?;
    let (_, main_root) = parse_plist_bytes(&main_plist)?;
    let main_exec_name = main_root
        .as_dict()
        .and_then(|d| d.get("CFBundleExecutable"))
        .and_then(PlistValue::as_str)
        .map(String::from)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "IPA Info.plist missing CFBundleExecutable".to_string(),
        })?;

    // Collect binaries from `.ipa`: (binary_name, entry_path, is_main, MachoBinaryInfo)
    let mut ipa_binaries: Vec<(String, String, bool, MachoBinaryInfo)> = Vec::new();
    let main_exec_path = format!("{app_prefix}{main_exec_name}");
    if !ipa_zip.contains(&main_exec_path) {
        return Err(FastlaneError::ArchiveError {
            message: format!("IPA missing main executable '{main_exec_path}'"),
        });
    }
    let main_exec_bytes = ipa_zip.read_entry(&main_exec_path)?;
    ipa_binaries.push((
        main_exec_name,
        main_exec_path,
        true,
        parse_macho_bytes(&main_exec_bytes)?,
    ));

    // Also inspect embedded `PlugIns/*.appex` and `Frameworks/*.framework` executables
    let plugins_prefix = format!("{app_prefix}PlugIns/");
    let frameworks_prefix = format!("{app_prefix}Frameworks/");
    for entry in ipa_zip.entries() {
        if entry.name.starts_with(&plugins_prefix) && entry.name.ends_with("/Info.plist") {
            let rel = &entry.name[plugins_prefix.len()..];
            let parts: Vec<&str> = rel.split('/').collect();
            if parts.len() == 2 && parts[0].ends_with(".appex") {
                if let Ok(raw) = ipa_zip.read_entry_meta(entry) {
                    if let Ok((_, root)) = parse_plist_bytes(&raw) {
                        if let Some(exec) = root
                            .as_dict()
                            .and_then(|d| d.get("CFBundleExecutable"))
                            .and_then(PlistValue::as_str)
                        {
                            let exec_path = format!("{plugins_prefix}{}/{exec}", parts[0]);
                            if ipa_zip.contains(&exec_path) {
                                if let Ok(bin_bytes) = ipa_zip.read_entry(&exec_path) {
                                    if let Ok(macho) = parse_macho_bytes(&bin_bytes) {
                                        ipa_binaries.push((
                                            exec.to_string(),
                                            exec_path,
                                            false,
                                            macho,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if entry.name.starts_with(&frameworks_prefix) {
            let rel = &entry.name[frameworks_prefix.len()..];
            let parts: Vec<&str> = rel.split('/').collect();
            if parts.len() == 2 && parts[0].ends_with(".framework") {
                let fw_name = parts[0].trim_end_matches(".framework");
                if parts[1] == fw_name {
                    if let Ok(bin_bytes) = ipa_zip.read_entry_meta(entry) {
                        if let Ok(macho) = parse_macho_bytes(&bin_bytes) {
                            ipa_binaries.push((
                                fw_name.to_string(),
                                entry.name.clone(),
                                false,
                                macho,
                            ));
                        }
                    }
                }
            }
        }
    }

    // Index dSYM bundles by binary_name
    let mut dsym_by_name: BTreeMap<String, &DsymBundleInspection> = BTreeMap::new();
    for b in &dsym_info.bundles {
        dsym_by_name.insert(b.binary_name.clone(), b);
    }

    let mut matches = Vec::new();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut used_dsyms = BTreeSet::new();
    let mut total_slices_checked = 0usize;
    let mut matched_slices = 0usize;

    for (bin_name, ipa_path, is_main, ipa_macho) in &ipa_binaries {
        // Advisory checks on IPA slices (encryption / code signature)
        for slice in &ipa_macho.slices {
            if slice.encryption.as_ref().is_some_and(|e| e.is_encrypted) {
                warnings.push(DsymVerificationIssue {
                    severity: DsymVerificationSeverity::Warning,
                    code: "macho_encrypted_binary".to_string(),
                    binary: bin_name.clone(),
                    message: format!(
                        "{bin_name} ({}) has FairPlay encryption enabled (cryptid != 0)",
                        slice.arch
                    ),
                });
            }
            if !slice.has_code_signature {
                warnings.push(DsymVerificationIssue {
                    severity: DsymVerificationSeverity::Warning,
                    code: "macho_missing_code_signature".to_string(),
                    binary: bin_name.clone(),
                    message: format!(
                        "{bin_name} ({}) has no LC_CODE_SIGNATURE load command",
                        slice.arch
                    ),
                });
            }
        }

        let ipa_uuids = ipa_macho.uuids_by_arch();
        if ipa_uuids.is_empty() {
            errors.push(DsymVerificationIssue {
                severity: DsymVerificationSeverity::Error,
                code: "ipa_missing_lc_uuid".to_string(),
                binary: bin_name.clone(),
                message: format!(
                    "IPA binary '{bin_name}' ({ipa_path}) contains no LC_UUID load command"
                ),
            });
            matches.push(DsymBinaryMatch {
                binary_name: bin_name.clone(),
                is_main_executable: *is_main,
                ipa_entry_path: ipa_path.clone(),
                dsym_entry_path: None,
                status: DsymMatchStatus::MissingIpaUuid,
                matched_arches: BTreeMap::new(),
                missing_arches: Vec::new(),
                mismatched_arches: Vec::new(),
            });
            continue;
        }

        total_slices_checked += ipa_uuids.len();

        let Some(dsym) = dsym_by_name.get(bin_name).copied() else {
            errors.push(DsymVerificationIssue {
                severity: DsymVerificationSeverity::Error,
                code: "missing_dsym_binary".to_string(),
                binary: bin_name.clone(),
                message: format!(
                    "No matching DWARF binary found in .dSYM.zip for '{bin_name}' (arches: {})",
                    ipa_uuids.keys().cloned().collect::<Vec<_>>().join(", ")
                ),
            });
            matches.push(DsymBinaryMatch {
                binary_name: bin_name.clone(),
                is_main_executable: *is_main,
                ipa_entry_path: ipa_path.clone(),
                dsym_entry_path: None,
                status: DsymMatchStatus::MissingDsym,
                matched_arches: BTreeMap::new(),
                missing_arches: ipa_uuids.keys().cloned().collect(),
                mismatched_arches: Vec::new(),
            });
            continue;
        };

        used_dsyms.insert(bin_name.clone());

        // Check dSYM filetype is MH_DSYM
        for s in &dsym.macho.slices {
            if s.filetype != MachoFileType::Dsym {
                warnings.push(DsymVerificationIssue {
                    severity: DsymVerificationSeverity::Warning,
                    code: "dsym_unexpected_filetype".to_string(),
                    binary: bin_name.clone(),
                    message: format!(
                        "dSYM slice '{}' ({}) has Mach-O filetype {:?}, expected MH_DSYM",
                        dsym.dwarf_entry_path, s.arch, s.filetype
                    ),
                });
            }
        }

        let dsym_uuids = dsym.macho.uuids_by_arch();
        let mut matched_arches = BTreeMap::new();
        let mut missing_arches = Vec::new();
        let mut mismatched_arches = Vec::new();

        for (arch, ipa_uuid) in &ipa_uuids {
            match dsym_uuids.get(arch) {
                Some(dsym_uuid) if dsym_uuid == ipa_uuid => {
                    matched_arches.insert(arch.clone(), ipa_uuid.clone());
                    matched_slices += 1;
                }
                Some(dsym_uuid) => {
                    mismatched_arches.push(DsymUuidMismatch {
                        arch: arch.clone(),
                        ipa_uuid: ipa_uuid.clone(),
                        dsym_uuid: dsym_uuid.clone(),
                    });
                    errors.push(DsymVerificationIssue {
                        severity: DsymVerificationSeverity::Error,
                        code: "dsym_uuid_mismatch".to_string(),
                        binary: bin_name.clone(),
                        message: format!(
                            "Stale/mismatched dSYM for '{bin_name}' ({arch}): IPA UUID {ipa_uuid} != dSYM UUID {dsym_uuid}"
                        ),
                    });
                }
                None => {
                    missing_arches.push(arch.clone());
                    errors.push(DsymVerificationIssue {
                        severity: DsymVerificationSeverity::Error,
                        code: "dsym_missing_arch_slice".to_string(),
                        binary: bin_name.clone(),
                        message: format!(
                            "dSYM for '{bin_name}' is missing architecture slice '{arch}' (IPA UUID {ipa_uuid})"
                        ),
                    });
                }
            }
        }

        let status = if !mismatched_arches.is_empty() {
            DsymMatchStatus::UuidMismatch
        } else if !missing_arches.is_empty() {
            DsymMatchStatus::MissingArch
        } else {
            DsymMatchStatus::Matched
        };

        matches.push(DsymBinaryMatch {
            binary_name: bin_name.clone(),
            is_main_executable: *is_main,
            ipa_entry_path: ipa_path.clone(),
            dsym_entry_path: Some(dsym.dwarf_entry_path.clone()),
            status,
            matched_arches,
            missing_arches,
            mismatched_arches,
        });
    }

    let extra_dsym_binaries: Vec<String> = dsym_by_name
        .keys()
        .filter(|name| !used_dsyms.contains(*name))
        .cloned()
        .collect();

    let valid = errors.is_empty();
    Ok(DsymVerificationReport {
        valid,
        ready_for_symbol_upload: valid
            && total_slices_checked > 0
            && matched_slices == total_slices_checked,
        total_binaries_checked: ipa_binaries.len(),
        total_slices_checked,
        matched_slices,
        matches,
        extra_dsym_binaries,
        errors,
        warnings,
    })
}

/// Verify an `.ipa` file on disk against an accompanying `.dSYM.zip` file on disk.
pub fn verify_ipa_dsym_match_files(
    ipa_path: &Path,
    dsym_zip_path: &Path,
    limits: ZipLimits,
) -> Result<DsymVerificationReport, FastlaneError> {
    let ipa_bytes = fs::read(ipa_path)?;
    let dsym_bytes = fs::read(dsym_zip_path)?;
    verify_ipa_dsym_match_bytes(&ipa_bytes, &dsym_bytes, limits)
}

// ---------------------------------------------------------------------------
// Endian readers
// ---------------------------------------------------------------------------

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, FastlaneError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "Mach-O u32 offset overflow".to_string(),
        })?;
    let s = bytes
        .get(offset..end)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading Mach-O u32 at {offset}"),
        })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(s);
    Ok(u32::from_be_bytes(arr))
}

fn read_u32_endian(bytes: &[u8], offset: usize, is_le: bool) -> Result<u32, FastlaneError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "Mach-O u32 offset overflow".to_string(),
        })?;
    let s = bytes
        .get(offset..end)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading Mach-O u32 at {offset}"),
        })?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(s);
    Ok(if is_le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64_endian(bytes: &[u8], offset: usize, is_le: bool) -> Result<u64, FastlaneError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: "Mach-O u64 offset overflow".to_string(),
        })?;
    let s = bytes
        .get(offset..end)
        .ok_or_else(|| FastlaneError::ArchiveError {
            message: format!("unexpected EOF reading Mach-O u64 at {offset}"),
        })?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(s);
    Ok(if is_le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

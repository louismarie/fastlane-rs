use crate::crypto::{base64_decode, base64_encode_wrapped, md5_digest};
use crate::error::FastlaneError;
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes256;
use pbkdf2::pbkdf2_hmac;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

pub const OPENSSL_SALTED_MAGIC: &[u8; 8] = b"Salted__";
pub const OPENSSL_DEFAULT_PBKDF2_ITERATIONS: u32 = 10_000;
const MAX_PLIST_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kdf", rename_all = "snake_case")]
pub enum OpenSslKdf {
    Pbkdf2Sha256 { iterations: u32 },
    EvpBytesToKeyMd5,
}

impl Default for OpenSslKdf {
    fn default() -> Self {
        Self::Pbkdf2Sha256 {
            iterations: OPENSSL_DEFAULT_PBKDF2_ITERATIONS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecryptedMatchFile {
    pub plaintext: Vec<u8>,
    pub kdf: OpenSslKdf,
    pub was_base64: bool,
    pub salt: [u8; 8],
}

fn derive_key_iv(
    passphrase: &[u8],
    salt: &[u8; 8],
    kdf: OpenSslKdf,
) -> Result<([u8; 32], [u8; 16]), FastlaneError> {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    match kdf {
        OpenSslKdf::Pbkdf2Sha256 { iterations } => {
            if iterations == 0 {
                return Err(FastlaneError::VaultError {
                    message: "PBKDF2 iteration count must be >= 1".to_string(),
                });
            }
            let mut key_iv = [0u8; 48];
            pbkdf2_hmac::<Sha256>(passphrase, salt, iterations, &mut key_iv);
            let (k_part, iv_part) = key_iv.split_at(32);
            key.copy_from_slice(k_part);
            iv.copy_from_slice(iv_part);
        }
        OpenSslKdf::EvpBytesToKeyMd5 => {
            // OpenSSL EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), salt, pass, passlen, 1, key, iv)
            // D_1 = MD5(pass || salt)
            // D_2 = MD5(D_1 || pass || salt)
            // D_3 = MD5(D_2 || pass || salt)
            // key = D_1 || D_2, iv = D_3
            let mut buf = Vec::with_capacity(16 + passphrase.len() + 8);
            buf.extend_from_slice(passphrase);
            buf.extend_from_slice(salt);
            let d1 = md5_digest(&buf);

            buf.clear();
            buf.extend_from_slice(&d1);
            buf.extend_from_slice(passphrase);
            buf.extend_from_slice(salt);
            let d2 = md5_digest(&buf);

            buf.clear();
            buf.extend_from_slice(&d2);
            buf.extend_from_slice(passphrase);
            buf.extend_from_slice(salt);
            let d3 = md5_digest(&buf);

            let (k0, k1) = key.split_at_mut(16);
            k0.copy_from_slice(&d1);
            k1.copy_from_slice(&d2);
            iv.copy_from_slice(&d3);
        }
    }
    Ok((key, iv))
}

/// Encrypt `plaintext` in exact OpenSSL `Salted__` AES-256-CBC binary format with an explicit 8-byte salt.
pub fn encrypt_openssl_raw_with_salt(
    plaintext: &[u8],
    passphrase: &str,
    salt: [u8; 8],
    kdf: OpenSslKdf,
) -> Result<Vec<u8>, FastlaneError> {
    let (key, iv) = derive_key_iv(passphrase.as_bytes(), &salt, kdf)?;
    let enc = Aes256CbcEnc::new_from_slices(&key, &iv).map_err(|e| FastlaneError::VaultError {
        message: format!("failed initializing AES-256-CBC encryptor: {e}"),
    })?;
    let ciphertext = enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut out = Vec::with_capacity(16 + ciphertext.len());
    out.extend_from_slice(OPENSSL_SALTED_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Encrypt `plaintext` in exact OpenSSL `Salted__` AES-256-CBC binary format using a random 8-byte salt.
pub fn encrypt_openssl_raw(
    plaintext: &[u8],
    passphrase: &str,
    kdf: OpenSslKdf,
) -> Result<Vec<u8>, FastlaneError> {
    let mut salt = [0u8; 8];
    OsRng.fill_bytes(&mut salt);
    encrypt_openssl_raw_with_salt(plaintext, passphrase, salt, kdf)
}

/// Decrypt an OpenSSL `Salted__` AES-256-CBC binary payload using the specified KDF.
pub fn decrypt_openssl_raw(
    data: &[u8],
    passphrase: &str,
    kdf: OpenSslKdf,
) -> Result<(Vec<u8>, [u8; 8]), FastlaneError> {
    if data.len() < 32 {
        return Err(FastlaneError::VaultError {
            message: format!(
                "OpenSSL Salted__ ciphertext too short ({} bytes, minimum 32)",
                data.len()
            ),
        });
    }
    let header = data.get(..8).ok_or_else(|| FastlaneError::VaultError {
        message: "missing OpenSSL header".to_string(),
    })?;
    if header != OPENSSL_SALTED_MAGIC {
        return Err(FastlaneError::VaultError {
            message: "invalid OpenSSL header: expected 'Salted__'".to_string(),
        });
    }
    let salt_slice = data.get(8..16).ok_or_else(|| FastlaneError::VaultError {
        message: "missing 8-byte OpenSSL salt".to_string(),
    })?;
    let mut salt = [0u8; 8];
    salt.copy_from_slice(salt_slice);

    let ciphertext = data.get(16..).ok_or_else(|| FastlaneError::VaultError {
        message: "missing ciphertext payload".to_string(),
    })?;
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(FastlaneError::VaultError {
            message: format!(
                "ciphertext length {} is not a non-zero multiple of 16 bytes",
                ciphertext.len()
            ),
        });
    }

    let (key, iv) = derive_key_iv(passphrase.as_bytes(), &salt, kdf)?;
    let dec = Aes256CbcDec::new_from_slices(&key, &iv).map_err(|e| FastlaneError::VaultError {
        message: format!("failed initializing AES-256-CBC decryptor: {e}"),
    })?;
    let plaintext = dec
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| FastlaneError::VaultError {
            message: "AES-256-CBC PKCS#7 unpadding failed (wrong passphrase or KDF)".to_string(),
        })?;
    Ok((plaintext, salt))
}

/// Encrypt `plaintext` as Base64-armored OpenSSL `Salted__` AES-256-CBC (64-char lines, matching `openssl enc -a`).
pub fn encrypt_openssl_base64_with_salt(
    plaintext: &[u8],
    passphrase: &str,
    salt: [u8; 8],
    kdf: OpenSslKdf,
) -> Result<String, FastlaneError> {
    let raw = encrypt_openssl_raw_with_salt(plaintext, passphrase, salt, kdf)?;
    Ok(base64_encode_wrapped(&raw, 64))
}

/// Encrypt `plaintext` as Base64-armored OpenSSL `Salted__` AES-256-CBC with a random salt.
pub fn encrypt_openssl_base64(
    plaintext: &[u8],
    passphrase: &str,
    kdf: OpenSslKdf,
) -> Result<String, FastlaneError> {
    let raw = encrypt_openssl_raw(plaintext, passphrase, kdf)?;
    Ok(base64_encode_wrapped(&raw, 64))
}

/// Decrypt a Base64-armored OpenSSL `Salted__` AES-256-CBC payload.
pub fn decrypt_openssl_base64(
    armored: &str,
    passphrase: &str,
    kdf: OpenSslKdf,
) -> Result<(Vec<u8>, [u8; 8]), FastlaneError> {
    let raw = base64_decode(armored).map_err(|e| FastlaneError::VaultError {
        message: format!("invalid base64 in match file: {e}"),
    })?;
    decrypt_openssl_raw(&raw, passphrase, kdf)
}

/// Decrypt a `fastlane match` encrypted file, accepting either raw `Salted__` binary
/// or Base64-armored (`U2FsdGVkX1...`) payloads using the given KDF.
pub fn decrypt_match_file_with_kdf(
    data: &[u8],
    passphrase: &str,
    kdf: OpenSslKdf,
) -> Result<DecryptedMatchFile, FastlaneError> {
    if data.starts_with(OPENSSL_SALTED_MAGIC) {
        let (plaintext, salt) = decrypt_openssl_raw(data, passphrase, kdf)?;
        return Ok(DecryptedMatchFile {
            plaintext,
            kdf,
            was_base64: false,
            salt,
        });
    }
    let text = std::str::from_utf8(data).map_err(|_| FastlaneError::VaultError {
        message: "encrypted match file is neither raw Salted__ nor valid UTF-8 base64".to_string(),
    })?;
    let (plaintext, salt) = decrypt_openssl_base64(text, passphrase, kdf)?;
    Ok(DecryptedMatchFile {
        plaintext,
        kdf,
        was_base64: true,
        salt,
    })
}

/// Decrypt a `fastlane match` encrypted file, auto-detecting raw vs Base64 armor and trying
/// modern PBKDF2-SHA256 (10,000 iterations) before falling back to legacy EVP_BytesToKey MD5.
pub fn decrypt_match_file_auto(
    data: &[u8],
    passphrase: &str,
) -> Result<DecryptedMatchFile, FastlaneError> {
    let modern = OpenSslKdf::default();
    if let Ok(res) = decrypt_match_file_with_kdf(data, passphrase, modern) {
        return Ok(res);
    }
    decrypt_match_file_with_kdf(data, passphrase, OpenSslKdf::EvpBytesToKeyMd5)
}

// ---------------------------------------------------------------------------
// .mobileprovision CMS/PKCS#7 XML Plist Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum PlistValue {
    String(String),
    Integer(i64),
    Bool(bool),
    Date(String),
    Data(String),
    Real(String),
    Array(Vec<PlistValue>),
    Dict(BTreeMap<String, PlistValue>),
}

impl PlistValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PlistValue::String(s)
            | PlistValue::Date(s)
            | PlistValue::Data(s)
            | PlistValue::Real(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            PlistValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            PlistValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<String, PlistValue>> {
        match self {
            PlistValue::Dict(d) => Some(d),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProvisioningProfileType {
    Development,
    AdHoc,
    AppStore,
    Enterprise,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MobileProvision {
    pub uuid: String,
    pub name: String,
    pub app_id_name: String,
    pub team_identifier: Vec<String>,
    pub team_name: Option<String>,
    pub creation_date: Option<String>,
    pub expiration_date: String,
    pub provisioned_devices: Vec<String>,
    pub provisions_all_devices: bool,
    #[serde(default)]
    pub developer_certificates: Vec<String>,
    pub entitlements: BTreeMap<String, PlistValue>,
    pub profile_type: ProvisioningProfileType,
}

/// Extract the embedded XML plist document from raw `.mobileprovision` CMS/PKCS#7 binary bytes.
pub fn extract_mobileprovision_plist_xml(raw_cms: &[u8]) -> Result<String, FastlaneError> {
    let start = find_bytes(raw_cms, b"<?xml")
        .or_else(|| find_bytes(raw_cms, b"<plist"))
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "no embedded XML plist header found inside .mobileprovision payload"
                .to_string(),
        })?;
    let tail = raw_cms
        .get(start..)
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "invalid plist start offset".to_string(),
        })?;
    let end_rel =
        find_bytes(tail, b"</plist>").ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "unterminated XML plist (missing </plist>) inside .mobileprovision"
                .to_string(),
        })?;
    let end = start
        .saturating_add(end_rel)
        .saturating_add(b"</plist>".len());
    let xml_bytes =
        raw_cms
            .get(start..end)
            .ok_or_else(|| FastlaneError::ProvisioningProfileError {
                message: "invalid plist slice bounds".to_string(),
            })?;
    let xml =
        std::str::from_utf8(xml_bytes).map_err(|e| FastlaneError::ProvisioningProfileError {
            message: format!("embedded plist XML is not valid UTF-8: {e}"),
        })?;
    Ok(xml.to_string())
}

/// Parse a `.mobileprovision` CMS/PKCS#7 binary file (or raw XML plist) into a structured `MobileProvision`.
pub fn parse_mobileprovision(raw_cms: &[u8]) -> Result<MobileProvision, FastlaneError> {
    let xml = extract_mobileprovision_plist_xml(raw_cms)?;
    let root = parse_xml_plist_value(&xml)?;
    let dict = root
        .as_dict()
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "provisioning profile plist root must be a <dict>".to_string(),
        })?;

    let uuid = dict
        .get("UUID")
        .and_then(PlistValue::as_str)
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "missing required key 'UUID' in provisioning profile".to_string(),
        })?
        .to_string();

    let name = dict
        .get("Name")
        .and_then(PlistValue::as_str)
        .unwrap_or("")
        .to_string();

    let app_id_name = dict
        .get("AppIDName")
        .and_then(PlistValue::as_str)
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "missing required key 'AppIDName' in provisioning profile".to_string(),
        })?
        .to_string();

    let team_identifier = dict
        .get("TeamIdentifier")
        .and_then(PlistValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(PlistValue::as_str)
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let team_name = dict
        .get("TeamName")
        .and_then(PlistValue::as_str)
        .map(String::from);

    let creation_date = dict
        .get("CreationDate")
        .and_then(PlistValue::as_str)
        .map(String::from);

    let expiration_date = dict
        .get("ExpirationDate")
        .and_then(PlistValue::as_str)
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "missing required key 'ExpirationDate' in provisioning profile".to_string(),
        })?
        .to_string();

    let provisioned_devices = dict
        .get("ProvisionedDevices")
        .and_then(PlistValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(PlistValue::as_str)
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let provisions_all_devices = dict
        .get("ProvisionsAllDevices")
        .and_then(PlistValue::as_bool)
        .unwrap_or(false);

    let developer_certificates = dict
        .get("DeveloperCertificates")
        .and_then(PlistValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(PlistValue::as_str)
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let entitlements = dict
        .get("Entitlements")
        .and_then(PlistValue::as_dict)
        .cloned()
        .unwrap_or_default();

    let profile_type = if provisions_all_devices {
        ProvisioningProfileType::Enterprise
    } else if !provisioned_devices.is_empty() {
        if entitlements
            .get("get-task-allow")
            .and_then(PlistValue::as_bool)
            == Some(true)
        {
            ProvisioningProfileType::Development
        } else {
            ProvisioningProfileType::AdHoc
        }
    } else if entitlements.contains_key("application-identifier")
        || entitlements
            .get("get-task-allow")
            .and_then(PlistValue::as_bool)
            == Some(false)
    {
        ProvisioningProfileType::AppStore
    } else {
        ProvisioningProfileType::Unknown
    };

    Ok(MobileProvision {
        uuid,
        name,
        app_id_name,
        team_identifier,
        team_name,
        creation_date,
        expiration_date,
        provisioned_devices,
        provisions_all_devices,
        developer_certificates,
        entitlements,
        profile_type,
    })
}

/// Wrap an XML plist string inside a realistic DER CMS/PKCS#7 SignedData binary envelope
/// (useful for generating `.mobileprovision` test fixtures).
pub fn wrap_plist_in_cms_envelope(plist_xml: &str) -> Vec<u8> {
    let mut out = Vec::new();
    // ASN.1 SEQUENCE + OID 1.2.840.113549.1.7.2 (pkcs7-signedData) + binary header bytes
    out.extend_from_slice(&[
        0x30, 0x82, 0x04, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
        0xa0, 0x82, 0x03, 0xf1, 0x30, 0x82, 0x03, 0xed, 0x02, 0x01, 0x01, 0x04, 0x82, 0x01, 0x00,
    ]);
    out.extend_from_slice(plist_xml.as_bytes());
    // Trailing binary CMS certificate & signature bytes (intentionally non-UTF-8!)
    out.extend_from_slice(&[
        0xa0, 0x82, 0x01, 0x20, 0x30, 0x82, 0x01, 0x1c, 0xff, 0xfe, 0x80, 0x99, 0xde, 0xad, 0xbe,
        0xef,
    ]);
    out
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn parse_xml_plist_value(xml: &str) -> Result<PlistValue, FastlaneError> {
    let plist_start =
        xml.find("<plist")
            .ok_or_else(|| FastlaneError::ProvisioningProfileError {
                message: "missing <plist> root element".to_string(),
            })?;
    let after_open = xml
        .get(plist_start..)
        .and_then(|s| s.find('>'))
        .map(|rel| plist_start + rel + 1)
        .ok_or_else(|| FastlaneError::ProvisioningProfileError {
            message: "malformed <plist> opening tag".to_string(),
        })?;
    let mut parser = XmlPlistParser {
        src: xml,
        pos: after_open,
        depth: 0,
    };
    parser.parse_value()
}

struct XmlPlistParser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> XmlPlistParser<'a> {
    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            let r = self.rest();
            let ws_len = r
                .bytes()
                .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .count();
            self.pos = self.pos.saturating_add(ws_len);
            let r2 = self.rest();
            if r2.starts_with("<!--") {
                if let Some(end) = r2.find("-->") {
                    self.pos = self.pos.saturating_add(end + 3);
                    continue;
                }
            }
            break;
        }
    }

    fn parse_value(&mut self) -> Result<PlistValue, FastlaneError> {
        if self.depth >= MAX_PLIST_DEPTH {
            return Err(FastlaneError::ProvisioningProfileError {
                message: "maximum plist nesting depth exceeded".to_string(),
            });
        }
        self.skip_ws_and_comments();
        let rest = self.rest();
        if !rest.starts_with('<') {
            return Err(FastlaneError::ProvisioningProfileError {
                message: format!("expected XML tag at byte offset {}", self.pos),
            });
        }
        let close_angle =
            rest.find('>')
                .ok_or_else(|| FastlaneError::ProvisioningProfileError {
                    message: "unterminated XML tag".to_string(),
                })?;
        let tag_inner = rest.get(1..close_angle).unwrap_or("").trim();
        let self_closing = tag_inner.ends_with('/');
        let tag_name = tag_inner
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        self.pos = self.pos.saturating_add(close_angle + 1);

        match tag_name {
            "true" => Ok(PlistValue::Bool(true)),
            "false" => Ok(PlistValue::Bool(false)),
            "string" => {
                if self_closing {
                    Ok(PlistValue::String(String::new()))
                } else {
                    Ok(PlistValue::String(self.read_text_until("string")?))
                }
            }
            "date" => {
                if self_closing {
                    Ok(PlistValue::Date(String::new()))
                } else {
                    Ok(PlistValue::Date(
                        self.read_text_until("date")?.trim().to_string(),
                    ))
                }
            }
            "data" => {
                if self_closing {
                    Ok(PlistValue::Data(String::new()))
                } else {
                    let raw = self.read_text_until("data")?;
                    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
                    Ok(PlistValue::Data(compact))
                }
            }
            "real" => {
                if self_closing {
                    Ok(PlistValue::Real("0.0".to_string()))
                } else {
                    Ok(PlistValue::Real(
                        self.read_text_until("real")?.trim().to_string(),
                    ))
                }
            }
            "integer" => {
                if self_closing {
                    Ok(PlistValue::Integer(0))
                } else {
                    let txt = self.read_text_until("integer")?;
                    let val = txt.trim().parse::<i64>().map_err(|e| {
                        FastlaneError::ProvisioningProfileError {
                            message: format!("invalid <integer> value '{txt}': {e}"),
                        }
                    })?;
                    Ok(PlistValue::Integer(val))
                }
            }
            "array" => {
                if self_closing {
                    return Ok(PlistValue::Array(Vec::new()));
                }
                self.depth += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws_and_comments();
                    if self.rest().starts_with("</array>") {
                        self.pos = self.pos.saturating_add("</array>".len());
                        break;
                    }
                    if self.rest().is_empty() {
                        self.depth = self.depth.saturating_sub(1);
                        return Err(FastlaneError::ProvisioningProfileError {
                            message: "unterminated <array> element".to_string(),
                        });
                    }
                    let before = self.pos;
                    items.push(self.parse_value()?);
                    if self.pos == before {
                        self.depth = self.depth.saturating_sub(1);
                        return Err(FastlaneError::ProvisioningProfileError {
                            message: "stalled while parsing <array>".to_string(),
                        });
                    }
                }
                self.depth = self.depth.saturating_sub(1);
                Ok(PlistValue::Array(items))
            }
            "dict" => {
                if self_closing {
                    return Ok(PlistValue::Dict(BTreeMap::new()));
                }
                self.depth += 1;
                let mut map = BTreeMap::new();
                loop {
                    self.skip_ws_and_comments();
                    if self.rest().starts_with("</dict>") {
                        self.pos = self.pos.saturating_add("</dict>".len());
                        break;
                    }
                    if self.rest().is_empty() {
                        self.depth = self.depth.saturating_sub(1);
                        return Err(FastlaneError::ProvisioningProfileError {
                            message: "unterminated <dict> element".to_string(),
                        });
                    }
                    if !self.rest().starts_with("<key>") {
                        self.depth = self.depth.saturating_sub(1);
                        return Err(FastlaneError::ProvisioningProfileError {
                            message: format!("expected <key> inside <dict> at offset {}", self.pos),
                        });
                    }
                    self.pos = self.pos.saturating_add("<key>".len());
                    let key = self.read_text_until("key")?;
                    let val = self.parse_value()?;
                    map.insert(key, val);
                }
                self.depth = self.depth.saturating_sub(1);
                Ok(PlistValue::Dict(map))
            }
            other => Err(FastlaneError::ProvisioningProfileError {
                message: format!("unexpected plist XML tag <{other}>"),
            }),
        }
    }

    fn read_text_until(&mut self, tag: &str) -> Result<String, FastlaneError> {
        let closing = format!("</{tag}>");
        let rest = self.rest();
        let end = rest
            .find(&closing)
            .ok_or_else(|| FastlaneError::ProvisioningProfileError {
                message: format!("missing closing tag {closing}"),
            })?;
        let raw = rest.get(..end).unwrap_or("");
        self.pos = self.pos.saturating_add(end + closing.len());
        Ok(xml_unescape(raw))
    }
}

fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

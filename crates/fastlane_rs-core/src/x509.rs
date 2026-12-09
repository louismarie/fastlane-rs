use crate::crypto::{base64_decode, base64_encode_wrapped, hex_encode, sha1, sha256};
use crate::error::FastlaneError;
use crate::match_vault::{MobileProvision, PlistValue, ProvisioningProfileType};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_DER_DEPTH: usize = 32;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_TELETEX_STRING: u8 = 0x14;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_BMP_STRING: u8 = 0x1E;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX_EXPLICIT_0: u8 = 0xA0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct X509Certificate {
    pub version: u8,
    pub serial_number: String,
    pub signature_algorithm_oid: String,
    pub issuer_cn: Option<String>,
    pub issuer_ou: Option<String>,
    pub issuer_o: Option<String>,
    pub issuer_c: Option<String>,
    pub subject_cn: Option<String>,
    pub subject_ou: Option<String>,
    pub subject_o: Option<String>,
    pub subject_c: Option<String>,
    pub subject_uid: Option<String>,
    pub not_before: String,
    pub not_after: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub public_key_algorithm_oid: Option<String>,
    pub sha1_fingerprint: String,
    pub sha256_fingerprint: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SigningIssueSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigningIssue {
    pub severity: SigningIssueSeverity,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigningVerifyOptions {
    pub expected_bundle_id: Option<String>,
    pub expected_team_id: Option<String>,
    pub expected_aps_environment: Option<String>,
    pub expected_profile_type: Option<ProvisioningProfileType>,
    /// Verification timestamp in Unix seconds (UTC).
    pub now_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigningVerificationReport {
    pub valid: bool,
    pub certificate: X509Certificate,
    pub profile_uuid: String,
    pub profile_name: String,
    pub profile_type: ProvisioningProfileType,
    pub matched_cert_in_profile: bool,
    pub matched_bundle_id_pattern: Option<String>,
    pub team_id: Option<String>,
    pub errors: Vec<SigningIssue>,
    pub warnings: Vec<SigningIssue>,
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust ASN.1 DER Reader
// ---------------------------------------------------------------------------

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Result<DerTlv<'_>, FastlaneError> {
    let &tag = input
        .first()
        .ok_or_else(|| FastlaneError::CertificateError {
            message: "unexpected EOF while reading ASN.1 DER tag".to_string(),
        })?;
    let &len_byte = input
        .get(1)
        .ok_or_else(|| FastlaneError::CertificateError {
            message: "unexpected EOF while reading ASN.1 DER length".to_string(),
        })?;

    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 {
            return Err(FastlaneError::CertificateError {
                message: format!("unsupported ASN.1 DER length encoding ({num_octets} octets)"),
            });
        }
        let len_slice =
            input
                .get(2..2 + num_octets)
                .ok_or_else(|| FastlaneError::CertificateError {
                    message: "truncated ASN.1 DER multi-byte length".to_string(),
                })?;
        let mut len = 0usize;
        for &b in len_slice {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };

    let end = header_len
        .checked_add(value_len)
        .ok_or_else(|| FastlaneError::CertificateError {
            message: "ASN.1 DER length overflow".to_string(),
        })?;
    let value = input
        .get(header_len..end)
        .ok_or_else(|| FastlaneError::CertificateError {
            message: format!(
                "ASN.1 DER element length {value_len} exceeds remaining {} bytes",
                input.len().saturating_sub(header_len)
            ),
        })?;
    let rest = input.get(end..).unwrap_or(&[]);
    Ok(DerTlv { tag, value, rest })
}

fn expect_tlv<'a>(
    input: &'a [u8],
    expected_tag: u8,
    label: &str,
) -> Result<DerTlv<'a>, FastlaneError> {
    let tlv = read_tlv(input)?;
    if tlv.tag != expected_tag {
        return Err(FastlaneError::CertificateError {
            message: format!(
                "expected ASN.1 tag 0x{expected_tag:02x} for {label}, got 0x{:02x}",
                tlv.tag
            ),
        });
    }
    Ok(tlv)
}

fn decode_oid(bytes: &[u8]) -> Result<String, FastlaneError> {
    let &first = bytes
        .first()
        .ok_or_else(|| FastlaneError::CertificateError {
            message: "empty ASN.1 OID".to_string(),
        })?;
    let (arc0, arc1) = if first < 40 {
        (0u64, first as u64)
    } else if first < 80 {
        (1u64, (first - 40) as u64)
    } else {
        (2u64, (first - 80) as u64)
    };
    let mut arcs = vec![arc0.to_string(), arc1.to_string()];
    let mut idx = 1usize;
    while idx < bytes.len() {
        let mut val: u64 = 0;
        let mut consumed = 0usize;
        loop {
            let &b = bytes
                .get(idx)
                .ok_or_else(|| FastlaneError::CertificateError {
                    message: "truncated ASN.1 OID subidentifier".to_string(),
                })?;
            idx += 1;
            consumed += 1;
            if consumed > 9 {
                return Err(FastlaneError::CertificateError {
                    message: "ASN.1 OID subidentifier overflow".to_string(),
                });
            }
            val = (val << 7) | ((b & 0x7F) as u64);
            if (b & 0x80) == 0 {
                break;
            }
        }
        arcs.push(val.to_string());
    }
    Ok(arcs.join("."))
}

fn decode_asn1_string(tag: u8, bytes: &[u8]) -> Result<String, FastlaneError> {
    match tag {
        TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING | TAG_TELETEX_STRING => {
            Ok(String::from_utf8_lossy(bytes).to_string())
        }
        TAG_BMP_STRING => {
            if !bytes.len().is_multiple_of(2) {
                return Err(FastlaneError::CertificateError {
                    message: "odd byte length in ASN.1 BMPString".to_string(),
                });
            }
            let mut units = Vec::with_capacity(bytes.len() / 2);
            for pair in bytes.as_chunks::<2>().0 {
                units.push(u16::from_be_bytes(*pair));
            }
            Ok(String::from_utf16_lossy(&units))
        }
        other => Err(FastlaneError::CertificateError {
            message: format!("unsupported ASN.1 directory string tag 0x{other:02x}"),
        }),
    }
}

fn parse_name_rdns(bytes: &[u8], depth: usize) -> Result<BTreeMap<String, String>, FastlaneError> {
    if depth >= MAX_DER_DEPTH {
        return Err(FastlaneError::CertificateError {
            message: "ASN.1 DER nesting depth exceeded while parsing X.509 Name".to_string(),
        });
    }
    let mut out = BTreeMap::new();
    let mut cursor = bytes;
    while !cursor.is_empty() {
        let rdn_set = expect_tlv(cursor, TAG_SET, "RelativeDistinguishedName")?;
        cursor = rdn_set.rest;

        let mut set_cursor = rdn_set.value;
        while !set_cursor.is_empty() {
            let atv = expect_tlv(set_cursor, TAG_SEQUENCE, "AttributeTypeAndValue")?;
            set_cursor = atv.rest;

            let oid_tlv = expect_tlv(atv.value, TAG_OID, "attribute OID")?;
            let oid = decode_oid(oid_tlv.value)?;
            let val_tlv = read_tlv(oid_tlv.rest)?;
            let val = decode_asn1_string(val_tlv.tag, val_tlv.value)?;
            out.insert(oid, val);
        }
    }
    Ok(out)
}

fn parse_algorithm_oid(bytes: &[u8]) -> Result<String, FastlaneError> {
    let oid_tlv = expect_tlv(bytes, TAG_OID, "AlgorithmIdentifier.algorithm")?;
    decode_oid(oid_tlv.value)
}

fn parse_decimal_u32(s: &str, label: &str) -> Result<u32, FastlaneError> {
    s.parse::<u32>()
        .map_err(|_| FastlaneError::CertificateError {
            message: format!("invalid {label} component '{s}' in timestamp"),
        })
}

/// Convert a UTC civil date `(year, month 1..=12, day 1..=31, hour, minute, second)` to Unix seconds.
/// Uses Howard Hinnant's branch-free proleptic Gregorian algorithm.
pub fn utc_ymdhms_to_unix(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<i64, FastlaneError> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(FastlaneError::CertificateError {
            message: format!(
                "out-of-range UTC date/time {year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
            ),
        });
    }
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + (doe as i64) - 719_468;
    Ok(days_since_epoch * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second))
}

/// Parse an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix epoch seconds.
pub fn parse_iso8601_utc_to_unix(ts: &str) -> Result<i64, FastlaneError> {
    let clean = ts.trim();
    if clean.len() < 20 {
        return Err(FastlaneError::CertificateError {
            message: format!("invalid ISO-8601 UTC timestamp '{clean}'"),
        });
    }
    let year = clean
        .get(0..4)
        .ok_or_else(|| FastlaneError::CertificateError {
            message: format!("missing year in '{clean}'"),
        })?
        .parse::<i32>()
        .map_err(|_| FastlaneError::CertificateError {
            message: format!("invalid year in '{clean}'"),
        })?;
    let month = parse_decimal_u32(clean.get(5..7).unwrap_or(""), "month")?;
    let day = parse_decimal_u32(clean.get(8..10).unwrap_or(""), "day")?;
    let hour = parse_decimal_u32(clean.get(11..13).unwrap_or(""), "hour")?;
    let minute = parse_decimal_u32(clean.get(14..16).unwrap_or(""), "minute")?;
    let second = parse_decimal_u32(clean.get(17..19).unwrap_or(""), "second")?;
    utc_ymdhms_to_unix(year, month, day, hour, minute, second)
}

fn parse_asn1_time(tlv: &DerTlv<'_>) -> Result<(String, i64), FastlaneError> {
    let raw = std::str::from_utf8(tlv.value).map_err(|_| FastlaneError::CertificateError {
        message: "non-UTF8 ASN.1 time string".to_string(),
    })?;
    match tlv.tag {
        TAG_UTC_TIME => {
            // YYMMDDHHMMSSZ (RFC 5280: YY >= 50 -> 19YY, YY < 50 -> 20YY)
            if raw.len() < 13 || !raw.ends_with('Z') {
                return Err(FastlaneError::CertificateError {
                    message: format!("malformed ASN.1 UTCTime '{raw}'"),
                });
            }
            let yy = parse_decimal_u32(raw.get(0..2).unwrap_or(""), "year")?;
            let year = if yy >= 50 {
                1900 + yy as i32
            } else {
                2000 + yy as i32
            };
            let month = parse_decimal_u32(raw.get(2..4).unwrap_or(""), "month")?;
            let day = parse_decimal_u32(raw.get(4..6).unwrap_or(""), "day")?;
            let hour = parse_decimal_u32(raw.get(6..8).unwrap_or(""), "hour")?;
            let minute = parse_decimal_u32(raw.get(8..10).unwrap_or(""), "minute")?;
            let second = parse_decimal_u32(raw.get(10..12).unwrap_or(""), "second")?;
            let unix = utc_ymdhms_to_unix(year, month, day, hour, minute, second)?;
            let iso = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
            Ok((iso, unix))
        }
        TAG_GENERALIZED_TIME => {
            // YYYYMMDDHHMMSSZ
            if raw.len() < 15 || !raw.ends_with('Z') {
                return Err(FastlaneError::CertificateError {
                    message: format!("malformed ASN.1 GeneralizedTime '{raw}'"),
                });
            }
            let year = parse_decimal_u32(raw.get(0..4).unwrap_or(""), "year")? as i32;
            let month = parse_decimal_u32(raw.get(4..6).unwrap_or(""), "month")?;
            let day = parse_decimal_u32(raw.get(6..8).unwrap_or(""), "day")?;
            let hour = parse_decimal_u32(raw.get(8..10).unwrap_or(""), "hour")?;
            let minute = parse_decimal_u32(raw.get(10..12).unwrap_or(""), "minute")?;
            let second = parse_decimal_u32(raw.get(12..14).unwrap_or(""), "second")?;
            let unix = utc_ymdhms_to_unix(year, month, day, hour, minute, second)?;
            let iso = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
            Ok((iso, unix))
        }
        other => Err(FastlaneError::CertificateError {
            message: format!(
                "expected UTCTime (0x17) or GeneralizedTime (0x18), got 0x{other:02x}"
            ),
        }),
    }
}

/// Parse a raw DER-encoded X.509 certificate in pure Rust (`#![forbid(unsafe_code)]`).
pub fn parse_x509_der(der: &[u8]) -> Result<X509Certificate, FastlaneError> {
    let cert_seq = expect_tlv(der, TAG_SEQUENCE, "Certificate")?;
    let tbs_seq = expect_tlv(cert_seq.value, TAG_SEQUENCE, "TBSCertificate")?;
    let mut tbs = tbs_seq.value;

    // Optional [0] EXPLICIT version (defaults to v1 = 0)
    let version = if tbs.first() == Some(&TAG_CTX_EXPLICIT_0) {
        let ver_ctx = expect_tlv(tbs, TAG_CTX_EXPLICIT_0, "version")?;
        tbs = ver_ctx.rest;
        let ver_int = expect_tlv(ver_ctx.value, TAG_INTEGER, "version INTEGER")?;
        let raw_v = ver_int.value.last().copied().unwrap_or(0);
        raw_v.saturating_add(1)
    } else {
        1
    };

    // serialNumber INTEGER
    let serial_tlv = expect_tlv(tbs, TAG_INTEGER, "serialNumber")?;
    tbs = serial_tlv.rest;
    let serial_trimmed = if serial_tlv.value.len() > 1 && serial_tlv.value.first() == Some(&0x00) {
        serial_tlv.value.get(1..).unwrap_or(serial_tlv.value)
    } else {
        serial_tlv.value
    };
    let serial_number = hex_encode(serial_trimmed).to_ascii_uppercase();

    // signature AlgorithmIdentifier
    let sig_alg_tlv = expect_tlv(tbs, TAG_SEQUENCE, "TBSCertificate.signature")?;
    tbs = sig_alg_tlv.rest;
    let signature_algorithm_oid = parse_algorithm_oid(sig_alg_tlv.value)?;

    // issuer Name
    let issuer_tlv = expect_tlv(tbs, TAG_SEQUENCE, "issuer")?;
    tbs = issuer_tlv.rest;
    let issuer_rdns = parse_name_rdns(issuer_tlv.value, 1)?;

    // validity Validity ::= SEQUENCE { notBefore, notAfter }
    let validity_tlv = expect_tlv(tbs, TAG_SEQUENCE, "validity")?;
    tbs = validity_tlv.rest;
    let not_before_tlv = read_tlv(validity_tlv.value)?;
    let not_after_tlv = read_tlv(not_before_tlv.rest)?;
    let (not_before, not_before_unix) = parse_asn1_time(&not_before_tlv)?;
    let (not_after, not_after_unix) = parse_asn1_time(&not_after_tlv)?;

    // subject Name
    let subject_tlv = expect_tlv(tbs, TAG_SEQUENCE, "subject")?;
    tbs = subject_tlv.rest;
    let subject_rdns = parse_name_rdns(subject_tlv.value, 1)?;

    // subjectPublicKeyInfo SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let public_key_algorithm_oid = if !tbs.is_empty() {
        let spki_tlv = expect_tlv(tbs, TAG_SEQUENCE, "subjectPublicKeyInfo")?;
        let alg_tlv = expect_tlv(
            spki_tlv.value,
            TAG_SEQUENCE,
            "subjectPublicKeyInfo.algorithm",
        )?;
        Some(parse_algorithm_oid(alg_tlv.value)?)
    } else {
        None
    };

    let sha1_fingerprint = hex_encode(&sha1(der));
    let sha256_fingerprint = hex_encode(&sha256(der));

    Ok(X509Certificate {
        version,
        serial_number,
        signature_algorithm_oid,
        issuer_cn: issuer_rdns.get("2.5.4.3").cloned(),
        issuer_ou: issuer_rdns.get("2.5.4.11").cloned(),
        issuer_o: issuer_rdns.get("2.5.4.10").cloned(),
        issuer_c: issuer_rdns.get("2.5.4.6").cloned(),
        subject_cn: subject_rdns.get("2.5.4.3").cloned(),
        subject_ou: subject_rdns.get("2.5.4.11").cloned(),
        subject_o: subject_rdns.get("2.5.4.10").cloned(),
        subject_c: subject_rdns.get("2.5.4.6").cloned(),
        subject_uid: subject_rdns.get("0.9.2342.19200300.100.1.1").cloned(),
        not_before,
        not_after,
        not_before_unix,
        not_after_unix,
        public_key_algorithm_oid,
        sha1_fingerprint,
        sha256_fingerprint,
    })
}

/// Parse a PEM-encoded X.509 certificate (`-----BEGIN CERTIFICATE-----`).
pub fn parse_x509_pem(pem: &str) -> Result<X509Certificate, FastlaneError> {
    let der = pem_to_x509_der(pem)?;
    parse_x509_der(&der)
}

/// Extract raw DER bytes from a PEM-encoded X.509 certificate.
pub fn pem_to_x509_der(pem: &str) -> Result<Vec<u8>, FastlaneError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem
        .find(BEGIN)
        .ok_or_else(|| FastlaneError::CertificateError {
            message: "missing '-----BEGIN CERTIFICATE-----' PEM header".to_string(),
        })?
        + BEGIN.len();
    let tail = pem
        .get(start..)
        .ok_or_else(|| FastlaneError::CertificateError {
            message: "invalid PEM certificate bounds".to_string(),
        })?;
    let end = tail
        .find(END)
        .ok_or_else(|| FastlaneError::CertificateError {
            message: "missing '-----END CERTIFICATE-----' PEM footer".to_string(),
        })?;
    let b64 = tail.get(..end).unwrap_or("");
    base64_decode(b64).map_err(|e| FastlaneError::CertificateError {
        message: format!("invalid base64 inside certificate PEM: {e}"),
    })
}

/// Auto-detect PEM vs raw DER X.509 certificate bytes and parse.
pub fn parse_x509_auto(input: &[u8]) -> Result<X509Certificate, FastlaneError> {
    if let Ok(text) = std::str::from_utf8(input) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            return parse_x509_pem(text);
        }
    }
    parse_x509_der(input)
}

/// Encode raw DER bytes as a standard 64-char wrapped PEM certificate.
pub fn x509_der_to_pem(der: &[u8]) -> String {
    let body = base64_encode_wrapped(der, 64);
    format!("-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n")
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust ASN.1 DER X.509 Certificate Builder (RFC 5280 compliant)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestX509Spec {
    pub serial_bytes: Vec<u8>,
    pub subject_cn: String,
    pub subject_ou: String,
    pub subject_o: String,
    pub subject_c: String,
    pub issuer_cn: String,
    pub issuer_o: String,
    /// `YYMMDDHHMMSSZ` (UTCTime) or `YYYYMMDDHHMMSSZ` (GeneralizedTime)
    pub not_before_asn1: String,
    /// `YYMMDDHHMMSSZ` (UTCTime) or `YYYYMMDDHHMMSSZ` (GeneralizedTime)
    pub not_after_asn1: String,
}

fn der_encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_encode_oid(arcs: &[u64]) -> Vec<u8> {
    let mut val = Vec::new();
    let a0 = arcs.first().copied().unwrap_or(0);
    let a1 = arcs.get(1).copied().unwrap_or(0);
    val.push((a0 * 40 + a1) as u8);
    for &arc in arcs.iter().skip(2) {
        let mut chunks = Vec::new();
        let mut rem = arc;
        chunks.push((rem & 0x7F) as u8);
        rem >>= 7;
        while rem > 0 {
            chunks.push(((rem & 0x7F) as u8) | 0x80);
            rem >>= 7;
        }
        chunks.reverse();
        val.extend_from_slice(&chunks);
    }
    der_encode_tlv(TAG_OID, &val)
}

fn der_encode_rdn(oid: &[u64], text: &str) -> Vec<u8> {
    let mut atv = Vec::new();
    atv.extend_from_slice(&der_encode_oid(oid));
    atv.extend_from_slice(&der_encode_tlv(TAG_UTF8_STRING, text.as_bytes()));
    let seq = der_encode_tlv(TAG_SEQUENCE, &atv);
    der_encode_tlv(TAG_SET, &seq)
}

fn der_encode_time(raw: &str) -> Vec<u8> {
    let tag = if raw.len() == 15 {
        TAG_GENERALIZED_TIME
    } else {
        TAG_UTC_TIME
    };
    der_encode_tlv(tag, raw.as_bytes())
}

/// Build a valid RFC 5280 DER-encoded X.509 v3 certificate from structured metadata
/// (compatible with OpenSSL `x509 -inform DER` and Apple `.mobileprovision` `DeveloperCertificates`).
pub fn build_x509_cert_der(spec: &TestX509Spec) -> Vec<u8> {
    let mut tbs = Vec::new();
    // [0] EXPLICIT version = v3 (INTEGER 2)
    let v3 = der_encode_tlv(TAG_INTEGER, &[0x02]);
    tbs.extend_from_slice(&der_encode_tlv(TAG_CTX_EXPLICIT_0, &v3));

    // serialNumber INTEGER (prepend 0x00 if MSB is set so it remains positive)
    let mut serial = spec.serial_bytes.clone();
    if serial.is_empty() {
        serial.push(0x01);
    }
    if serial.first().is_some_and(|&b| (b & 0x80) != 0) {
        serial.insert(0, 0x00);
    }
    tbs.extend_from_slice(&der_encode_tlv(TAG_INTEGER, &serial));

    // signature AlgorithmIdentifier: sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
    let mut alg_inner = der_encode_oid(&[1, 2, 840, 113_549, 1, 1, 11]);
    alg_inner.extend_from_slice(&der_encode_tlv(TAG_NULL, &[]));
    let sig_alg = der_encode_tlv(TAG_SEQUENCE, &alg_inner);
    tbs.extend_from_slice(&sig_alg);

    // issuer Name
    let mut issuer = Vec::new();
    issuer.extend_from_slice(&der_encode_rdn(&[2, 5, 4, 3], &spec.issuer_cn));
    issuer.extend_from_slice(&der_encode_rdn(&[2, 5, 4, 10], &spec.issuer_o));
    tbs.extend_from_slice(&der_encode_tlv(TAG_SEQUENCE, &issuer));

    // validity
    let mut validity = Vec::new();
    validity.extend_from_slice(&der_encode_time(&spec.not_before_asn1));
    validity.extend_from_slice(&der_encode_time(&spec.not_after_asn1));
    tbs.extend_from_slice(&der_encode_tlv(TAG_SEQUENCE, &validity));

    // subject Name
    let mut subject = Vec::new();
    if !spec.subject_cn.is_empty() {
        subject.extend_from_slice(&der_encode_rdn(&[2, 5, 4, 3], &spec.subject_cn));
    }
    if !spec.subject_ou.is_empty() {
        subject.extend_from_slice(&der_encode_rdn(&[2, 5, 4, 11], &spec.subject_ou));
    }
    if !spec.subject_o.is_empty() {
        subject.extend_from_slice(&der_encode_rdn(&[2, 5, 4, 10], &spec.subject_o));
    }
    if !spec.subject_c.is_empty() {
        subject.extend_from_slice(&der_encode_rdn(&[2, 5, 4, 6], &spec.subject_c));
    }
    tbs.extend_from_slice(&der_encode_tlv(TAG_SEQUENCE, &subject));

    // subjectPublicKeyInfo (rsaEncryption 1.2.840.113549.1.1.1 + minimal valid BIT STRING)
    let mut spki_alg = der_encode_oid(&[1, 2, 840, 113_549, 1, 1, 1]);
    spki_alg.extend_from_slice(&der_encode_tlv(TAG_NULL, &[]));
    let mut spki = der_encode_tlv(TAG_SEQUENCE, &spki_alg);
    let pub_key_bits = [0x00u8, 0x30, 0x07, 0x02, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03];
    spki.extend_from_slice(&der_encode_tlv(TAG_BIT_STRING, &pub_key_bits));
    tbs.extend_from_slice(&der_encode_tlv(TAG_SEQUENCE, &spki));

    let tbs_encoded = der_encode_tlv(TAG_SEQUENCE, &tbs);

    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs_encoded);
    cert_inner.extend_from_slice(&sig_alg);
    // signatureValue BIT STRING (deterministic SHA-256 over tbs for realism)
    let sig_digest = sha256(&tbs_encoded);
    let mut sig_bits = Vec::with_capacity(33);
    sig_bits.push(0x00); // 0 unused bits
    sig_bits.extend_from_slice(&sig_digest);
    cert_inner.extend_from_slice(&der_encode_tlv(TAG_BIT_STRING, &sig_bits));

    der_encode_tlv(TAG_SEQUENCE, &cert_inner)
}

// ---------------------------------------------------------------------------
// Signing Identity & Provisioning Profile Verification
// ---------------------------------------------------------------------------

/// Match an iOS bundle identifier against an Apple App ID bundle pattern
/// (e.g. exact `"com.example.app"`, prefix wildcard `"com.example.*"`, or global wildcard `"*"`).
pub fn bundle_id_matches_pattern(pattern: &str, bundle_id: &str) -> bool {
    let pat = pattern.trim();
    let bid = bundle_id.trim();
    if pat.is_empty() || bid.is_empty() {
        return false;
    }
    if pat == "*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix(".*") {
        // Must match `<prefix>.<non-empty>` and not `<prefix>` or `<prefix>2.foo`
        if let Some(rest) = bid.strip_prefix(prefix) {
            return rest.starts_with('.') && rest.len() > 1;
        }
        return false;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return bid.starts_with(prefix);
    }
    pat == bid
}

fn split_app_identifier(app_id: &str) -> Option<(&str, &str)> {
    app_id.split_once('.')
}

/// Verify that an X.509 signing certificate and a `.mobileprovision` profile are compatible,
/// unexpired, share the same Team ID, match the target bundle ID (including wildcards), and have
/// consistent entitlements (`get-task-allow`, `aps-environment`) before starting an Xcode build.
pub fn verify_signing_identity(
    cert: &X509Certificate,
    profile: &MobileProvision,
    opts: &SigningVerifyOptions,
) -> SigningVerificationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    // 1. Certificate validity window
    if opts.now_unix < cert.not_before_unix {
        errors.push(SigningIssue {
            severity: SigningIssueSeverity::Error,
            code: "cert_not_yet_valid".to_string(),
            message: format!(
                "signing certificate '{}' is not valid until {}",
                cert.subject_cn.as_deref().unwrap_or("<unknown>"),
                cert.not_before
            ),
        });
    }
    if opts.now_unix > cert.not_after_unix {
        errors.push(SigningIssue {
            severity: SigningIssueSeverity::Error,
            code: "cert_expired".to_string(),
            message: format!(
                "signing certificate '{}' expired on {}",
                cert.subject_cn.as_deref().unwrap_or("<unknown>"),
                cert.not_after
            ),
        });
    }

    // 2. Provisioning profile expiration
    match parse_iso8601_utc_to_unix(&profile.expiration_date) {
        Ok(exp_unix) => {
            if opts.now_unix > exp_unix {
                errors.push(SigningIssue {
                    severity: SigningIssueSeverity::Error,
                    code: "profile_expired".to_string(),
                    message: format!(
                        "provisioning profile '{}' expired on {}",
                        profile.name, profile.expiration_date
                    ),
                });
            }
        }
        Err(_) => {
            warnings.push(SigningIssue {
                severity: SigningIssueSeverity::Warning,
                code: "profile_expiration_unparseable".to_string(),
                message: format!(
                    "could not parse ExpirationDate '{}' in profile '{}'",
                    profile.expiration_date, profile.name
                ),
            });
        }
    }

    // 3. Certificate fingerprint present in profile DeveloperCertificates
    let mut matched_cert_in_profile = false;
    if profile.developer_certificates.is_empty() {
        errors.push(SigningIssue {
            severity: SigningIssueSeverity::Error,
            code: "profile_missing_developer_certificates".to_string(),
            message: format!(
                "provisioning profile '{}' contains no DeveloperCertificates entries",
                profile.name
            ),
        });
    } else {
        for b64_cert in &profile.developer_certificates {
            if let Ok(der) = base64_decode(b64_cert) {
                let fp256 = hex_encode(&sha256(&der));
                if fp256 == cert.sha256_fingerprint {
                    matched_cert_in_profile = true;
                    break;
                }
            }
        }
        if !matched_cert_in_profile {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "certificate_not_in_profile".to_string(),
                message: format!(
                    "signing certificate (SHA-1 {}) is not included in profile '{}' DeveloperCertificates ({} embedded cert(s))",
                    cert.sha1_fingerprint,
                    profile.name,
                    profile.developer_certificates.len()
                ),
            });
        }
    }

    // 4. Team ID consistency (certificate OU vs profile TeamIdentifier vs expected_team_id)
    let profile_team = profile.team_identifier.first().cloned();
    if let Some(ref cert_ou) = cert.subject_ou {
        if !profile.team_identifier.is_empty() && !profile.team_identifier.contains(cert_ou) {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "team_id_mismatch".to_string(),
                message: format!(
                    "certificate Team ID (OU={cert_ou}) does not match profile TeamIdentifier {:?}",
                    profile.team_identifier
                ),
            });
        }
        if let Some(ref exp_team) = opts.expected_team_id {
            if cert_ou != exp_team {
                errors.push(SigningIssue {
                    severity: SigningIssueSeverity::Error,
                    code: "expected_team_id_mismatch".to_string(),
                    message: format!(
                        "certificate Team ID (OU={cert_ou}) does not match expected team '{exp_team}'"
                    ),
                });
            }
        }
    } else {
        warnings.push(SigningIssue {
            severity: SigningIssueSeverity::Warning,
            code: "cert_missing_ou".to_string(),
            message: "signing certificate has no Organizational Unit (OU / Team ID)".to_string(),
        });
    }

    if let Some(ref exp_team) = opts.expected_team_id {
        if !profile.team_identifier.is_empty() && !profile.team_identifier.contains(exp_team) {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "profile_team_id_mismatch".to_string(),
                message: format!(
                    "profile TeamIdentifier {:?} does not contain expected team '{exp_team}'",
                    profile.team_identifier
                ),
            });
        }
    }

    // 5. Bundle ID matching against `application-identifier` entitlement (including wildcards)
    let mut matched_bundle_id_pattern = None;
    if let Some(app_id) = profile
        .entitlements
        .get("application-identifier")
        .and_then(PlistValue::as_str)
    {
        if let Some((prefix_team, pattern)) = split_app_identifier(app_id) {
            matched_bundle_id_pattern = Some(pattern.to_string());
            if !profile.team_identifier.is_empty()
                && !profile.team_identifier.iter().any(|t| t == prefix_team)
            {
                errors.push(SigningIssue {
                    severity: SigningIssueSeverity::Error,
                    code: "entitlement_team_prefix_mismatch".to_string(),
                    message: format!(
                        "application-identifier prefix '{prefix_team}' does not match profile TeamIdentifier {:?}",
                        profile.team_identifier
                    ),
                });
            }
            if let Some(ref expected_bid) = opts.expected_bundle_id {
                if !bundle_id_matches_pattern(pattern, expected_bid) {
                    errors.push(SigningIssue {
                        severity: SigningIssueSeverity::Error,
                        code: "bundle_id_mismatch".to_string(),
                        message: format!(
                            "bundle identifier '{expected_bid}' does not match profile pattern '{pattern}' (application-identifier='{app_id}')"
                        ),
                    });
                }
            }
        }
    } else if opts.expected_bundle_id.is_some() {
        errors.push(SigningIssue {
            severity: SigningIssueSeverity::Error,
            code: "missing_application_identifier".to_string(),
            message: "provisioning profile entitlements missing 'application-identifier'"
                .to_string(),
        });
    }

    // 6. Entitlement consistency (`get-task-allow`, `aps-environment`) & cert CN vs profile type
    let get_task_allow = profile
        .entitlements
        .get("get-task-allow")
        .and_then(PlistValue::as_bool);
    let aps_env = profile
        .entitlements
        .get("aps-environment")
        .and_then(PlistValue::as_str);

    if let Some(ref cn) = cert.subject_cn {
        let is_dist_cert = cn.starts_with("Apple Distribution")
            || cn.starts_with("iPhone Distribution")
            || cn.starts_with("Mac Installer Distribution");
        let is_dev_cert = cn.starts_with("Apple Development") || cn.starts_with("iPhone Developer");

        if is_dist_cert && profile.profile_type == ProvisioningProfileType::Development {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "cert_profile_type_mismatch".to_string(),
                message: format!(
                    "distribution certificate '{cn}' cannot be used with a Development provisioning profile"
                ),
            });
        }
        if is_dist_cert && get_task_allow == Some(true) {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "entitlement_get_task_allow_invalid".to_string(),
                message: "distribution signing cannot have get-task-allow=true".to_string(),
            });
        }
        if is_dev_cert
            && matches!(
                profile.profile_type,
                ProvisioningProfileType::AppStore
                    | ProvisioningProfileType::AdHoc
                    | ProvisioningProfileType::Enterprise
            )
        {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "cert_profile_type_mismatch".to_string(),
                message: format!(
                    "development certificate '{cn}' cannot be used with a {:?} provisioning profile",
                    profile.profile_type
                ),
            });
        }
    }

    if let Some(expected_type) = opts.expected_profile_type {
        if profile.profile_type != expected_type {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "profile_type_mismatch".to_string(),
                message: format!(
                    "expected {:?} provisioning profile, got {:?}",
                    expected_type, profile.profile_type
                ),
            });
        }
    }

    if let Some(ref expected_aps) = opts.expected_aps_environment {
        match aps_env {
            Some(actual) if actual == expected_aps => {}
            Some(actual) => errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "entitlement_aps_mismatch".to_string(),
                message: format!(
                    "profile aps-environment is '{actual}', expected '{expected_aps}'"
                ),
            }),
            None => errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "entitlement_aps_missing".to_string(),
                message: format!(
                    "profile is missing aps-environment entitlement (expected '{expected_aps}')"
                ),
            }),
        }
    } else if let Some(actual_aps) = aps_env {
        if profile.profile_type == ProvisioningProfileType::AppStore && actual_aps == "development"
        {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "entitlement_aps_mismatch".to_string(),
                message: "App Store profile cannot have aps-environment='development'".to_string(),
            });
        } else if profile.profile_type == ProvisioningProfileType::Development
            && actual_aps == "production"
        {
            errors.push(SigningIssue {
                severity: SigningIssueSeverity::Error,
                code: "entitlement_aps_mismatch".to_string(),
                message: "Development profile should not have aps-environment='production'"
                    .to_string(),
            });
        }
    }

    SigningVerificationReport {
        valid: errors.is_empty(),
        certificate: cert.clone(),
        profile_uuid: profile.uuid.clone(),
        profile_name: profile.name.clone(),
        profile_type: profile.profile_type,
        matched_cert_in_profile,
        matched_bundle_id_pattern,
        team_id: cert.subject_ou.clone().or(profile_team),
        errors,
        warnings,
    }
}

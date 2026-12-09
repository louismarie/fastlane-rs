use crate::error::FastlaneError;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use rand_core::OsRng;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs1v15::{
    Signature as RsaSignature, SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey,
};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use signature::{SignatureEncoding, Signer, Verifier};

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64STD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64url_encode(input: &[u8]) -> String {
    encode_b64_with_alphabet(input, B64URL_ALPHABET, false)
}

pub fn base64_encode(input: &[u8]) -> String {
    encode_b64_with_alphabet(input, B64STD_ALPHABET, true)
}

pub fn base64_encode_wrapped(input: &[u8], line_len: usize) -> String {
    let raw = base64_encode(input);
    if line_len == 0 || raw.is_empty() {
        return raw;
    }
    let mut out = String::with_capacity(raw.len() + raw.len() / line_len + 2);
    let bytes = raw.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let end = (idx + line_len).min(bytes.len());
        if let Some(chunk) = raw.get(idx..end) {
            out.push_str(chunk);
            out.push('\n');
        }
        idx = end;
    }
    out
}

fn encode_b64_with_alphabet(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let b0 = chunk[0] as u32;
        let b1 = chunk[1] as u32;
        let b2 = chunk[2] as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        push_b64(&mut out, alphabet, ((n >> 18) & 0x3f) as usize);
        push_b64(&mut out, alphabet, ((n >> 12) & 0x3f) as usize);
        push_b64(&mut out, alphabet, ((n >> 6) & 0x3f) as usize);
        push_b64(&mut out, alphabet, (n & 0x3f) as usize);
    }
    match rem {
        [b0] => {
            let n = (*b0 as u32) << 16;
            push_b64(&mut out, alphabet, ((n >> 18) & 0x3f) as usize);
            push_b64(&mut out, alphabet, ((n >> 12) & 0x3f) as usize);
            if pad {
                out.push_str("==");
            }
        }
        [b0, b1] => {
            let n = ((*b0 as u32) << 16) | ((*b1 as u32) << 8);
            push_b64(&mut out, alphabet, ((n >> 18) & 0x3f) as usize);
            push_b64(&mut out, alphabet, ((n >> 12) & 0x3f) as usize);
            push_b64(&mut out, alphabet, ((n >> 6) & 0x3f) as usize);
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }
    out
}

fn push_b64(out: &mut String, alphabet: &[u8; 64], idx: usize) {
    if let Some(&ch) = alphabet.get(idx) {
        out.push(ch as char);
    }
}

pub fn base64url_decode(input: &str) -> Result<Vec<u8>, FastlaneError> {
    let trimmed = input.trim_end_matches('=');
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(FastlaneError::ApiError {
            message: "invalid base64url length".to_string(),
        });
    }
    let mut vals = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => {
                return Err(FastlaneError::ApiError {
                    message: format!("invalid base64url byte: {b}"),
                });
            }
        };
        vals.push(v);
    }
    decode_b64_vals(&vals)
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, FastlaneError> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    let trimmed = match cleaned.iter().rposition(|&b| b != b'=') {
        Some(last) => cleaned.get(..=last).unwrap_or(&[]),
        None => &[],
    };
    if trimmed.len() % 4 == 1 {
        return Err(FastlaneError::CryptoError {
            message: "invalid base64 length".to_string(),
        });
    }
    let mut vals = Vec::with_capacity(trimmed.len());
    for &b in trimmed {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(FastlaneError::CryptoError {
                    message: format!("invalid base64 byte: {b}"),
                });
            }
        };
        vals.push(v);
    }
    decode_b64_vals(&vals)
}

fn decode_b64_vals(vals: &[u8]) -> Result<Vec<u8>, FastlaneError> {
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let (chunks, rem) = vals.as_chunks::<4>();
    for c in chunks {
        let v0 = c[0] as u32;
        let v1 = c[1] as u32;
        let v2 = c[2] as u32;
        let v3 = c[3] as u32;
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    match rem {
        [v0, v1] => {
            let n = ((*v0 as u32) << 18) | ((*v1 as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        [v0, v1, v2] => {
            let n = ((*v0 as u32) << 18) | ((*v1 as u32) << 12) | ((*v2 as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => {}
    }
    Ok(out)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let Some(&hi) = HEX.get((b >> 4) as usize) {
            out.push(hi as char);
        }
        if let Some(&lo) = HEX.get((b & 0x0f) as usize) {
            out.push(lo as char);
        }
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, FastlaneError> {
    let clean = input.trim();
    if !clean.len().is_multiple_of(2) {
        return Err(FastlaneError::CryptoError {
            message: "hex string must have even length".to_string(),
        });
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = decode_hex_nibble(bytes.get(i).copied().unwrap_or(0))?;
        let lo = decode_hex_nibble(bytes.get(i + 1).copied().unwrap_or(0))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, FastlaneError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(FastlaneError::CryptoError {
            message: format!("invalid hex byte: {b}"),
        }),
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Pure-Rust FIPS 180-4 SHA-1 digest (used for X.509 certificate fingerprints matching Apple `security find-identity`).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes(*chunk);
            }
        }
        for i in 16..80 {
            let v = w.get(i - 3).copied().unwrap_or(0)
                ^ w.get(i - 8).copied().unwrap_or(0)
                ^ w.get(i - 14).copied().unwrap_or(0)
                ^ w.get(i - 16).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = v.rotate_left(1);
            }
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    let words = [h0, h1, h2, h3, h4];
    for (idx, word) in words.iter().enumerate() {
        let bytes = word.to_be_bytes();
        if let Some(dest) = out.get_mut(idx * 4..idx * 4 + 4) {
            dest.copy_from_slice(&bytes);
        }
    }
    out
}

pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut out = [0u8; 32];
    if let Ok(mut mac) = HmacSha256::new_from_slice(key) {
        mac.update(data);
        let result = mac.finalize().into_bytes();
        out.copy_from_slice(&result);
    }
    out
}

fn load_p256_signing_key(pkcs8_pem: &str) -> Result<P256SigningKey, FastlaneError> {
    P256SigningKey::from_pkcs8_pem(pkcs8_pem)
        .or_else(|_| p256::SecretKey::from_sec1_pem(pkcs8_pem).map(P256SigningKey::from))
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed to parse P-256 private key PEM: {e}"),
        })
}

/// Sign an RFC 7515 ES256 signing input (`header.claims`) using a PKCS#8 `.p8` (or SEC1) P-256 PEM private key.
/// Returns the raw 64-byte `R || S` big-endian signature specified by RFC 7515 Section 3.4.
pub fn es256_sign_p8_pem(pkcs8_pem: &str, signing_input: &[u8]) -> Result<[u8; 64], FastlaneError> {
    let signing_key = load_p256_signing_key(pkcs8_pem)?;
    let sig: P256Signature = signing_key.sign(signing_input);
    let bytes = sig.to_bytes();
    let mut out = [0u8; 64];
    if bytes.len() != 64 {
        return Err(FastlaneError::CryptoError {
            message: format!("unexpected ES256 signature length: {}", bytes.len()),
        });
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Verify an RFC 7515 ES256 raw 64-byte `R || S` signature against a P-256 SPKI PEM public key.
pub fn es256_verify_pem(
    public_key_pem: &str,
    signing_input: &[u8],
    raw_rs_sig: &[u8],
) -> Result<(), FastlaneError> {
    let verifying_key = P256VerifyingKey::from_public_key_pem(public_key_pem).map_err(|e| {
        FastlaneError::CryptoError {
            message: format!("failed to parse P-256 public key PEM: {e}"),
        }
    })?;
    let sig = P256Signature::from_slice(raw_rs_sig).map_err(|e| FastlaneError::CryptoError {
        message: format!("invalid ES256 signature bytes: {e}"),
    })?;
    verifying_key
        .verify(signing_input, &sig)
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("ES256 signature verification failed: {e}"),
        })
}

/// Derive the SPKI public key PEM from a P-256 `.p8` PKCS#8 (or SEC1) private key PEM.
pub fn es256_public_key_pem_from_private(pkcs8_pem: &str) -> Result<String, FastlaneError> {
    let signing_key = load_p256_signing_key(pkcs8_pem)?;
    let verifying_key = signing_key.verifying_key();
    verifying_key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed encoding P-256 public key PEM: {e}"),
        })
}

/// Generate a fresh P-256 keypair as `(pkcs8_private_pem, spki_public_pem)`.
pub fn es256_generate_keypair_pem() -> Result<(String, String), FastlaneError> {
    let signing_key = P256SigningKey::random(&mut OsRng);
    let priv_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed encoding P-256 PKCS#8 PEM: {e}"),
        })?
        .to_string();
    let pub_pem = signing_key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed encoding P-256 public key PEM: {e}"),
        })?;
    Ok((priv_pem, pub_pem))
}

fn load_rsa_private_key(pem: &str) -> Result<RsaPrivateKey, FastlaneError> {
    RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed to parse RSA private key PEM: {e}"),
        })
}

fn load_rsa_public_key(pem: &str) -> Result<RsaPublicKey, FastlaneError> {
    RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed to parse RSA public key PEM: {e}"),
        })
}

/// Sign an RFC 7515 RS256 (RSASSA-PKCS1-v1_5 SHA-256) signing input using an RSA PKCS#8 or PKCS#1 PEM private key.
pub fn rs256_sign_pem(
    private_key_pem: &str,
    signing_input: &[u8],
) -> Result<Vec<u8>, FastlaneError> {
    let private_key = load_rsa_private_key(private_key_pem)?;
    let signing_key = RsaSigningKey::<Sha256>::new(private_key);
    let sig = signing_key.sign(signing_input);
    Ok(sig.to_bytes().to_vec())
}

/// Verify an RFC 7515 RS256 signature against an RSA SPKI or PKCS#1 PEM public key.
pub fn rs256_verify_pem(
    public_key_pem: &str,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), FastlaneError> {
    let public_key = load_rsa_public_key(public_key_pem)?;
    let verifying_key = RsaVerifyingKey::<Sha256>::new(public_key);
    let sig = RsaSignature::try_from(sig_bytes).map_err(|e| FastlaneError::CryptoError {
        message: format!("invalid RS256 signature bytes: {e}"),
    })?;
    verifying_key
        .verify(signing_input, &sig)
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("RS256 signature verification failed: {e}"),
        })
}

/// Derive the SPKI public key PEM from an RSA PKCS#8 or PKCS#1 private key PEM.
pub fn rs256_public_key_pem_from_private(private_key_pem: &str) -> Result<String, FastlaneError> {
    let private_key = load_rsa_private_key(private_key_pem)?;
    let public_key = RsaPublicKey::from(&private_key);
    public_key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed encoding RSA public key PEM: {e}"),
        })
}

/// Generate a fresh RSA keypair of `bits` (e.g. 2048) as `(pkcs8_private_pem, spki_public_pem)`.
pub fn rs256_generate_keypair_pem(bits: usize) -> Result<(String, String), FastlaneError> {
    let private_key =
        RsaPrivateKey::new(&mut OsRng, bits).map_err(|e| FastlaneError::CryptoError {
            message: format!("failed generating RSA-{bits} key: {e}"),
        })?;
    let priv_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed encoding RSA PKCS#8 PEM: {e}"),
        })?
        .to_string();
    let pub_pem = RsaPublicKey::from(&private_key)
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| FastlaneError::CryptoError {
            message: format!("failed encoding RSA public key PEM: {e}"),
        })?;
    Ok((priv_pem, pub_pem))
}

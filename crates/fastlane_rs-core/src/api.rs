use crate::crypto::{
    base64_encode, base64url_decode, base64url_encode, es256_sign_p8_pem, es256_verify_pem,
    hex_encode, hmac_sha256, md5_digest, rs256_sign_pem, rs256_verify_pem, sha256,
};
use crate::error::FastlaneError;
use crate::http::{
    send_http_request, send_http_request_binary, split_http_url, HttpRequest, HttpResponse,
    MockRouteResponse, RecordingMockServer,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub const APP_STORE_CONNECT_BASE_URL: &str = "https://api.appstoreconnect.apple.com";
pub const APP_STORE_CONNECT_AUDIENCE: &str = "appstoreconnect-v1";
pub const APP_STORE_CONNECT_MAX_TTL_SECS: u64 = 1200;

pub const GOOGLE_PLAY_BASE_URL: &str = "https://androidpublisher.googleapis.com";
pub const GOOGLE_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_PLAY_SCOPE: &str = "https://www.googleapis.com/auth/androidpublisher";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    pub typ: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppStoreConnectClaims {
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub iss: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub scope: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppStoreConnectJwtConfig {
    pub key_id: String,
    pub issuer_id: String,
    pub issued_at: u64,
    pub ttl_seconds: u64,
    pub scope: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecodedJwt {
    pub header: serde_json::Value,
    pub claims: serde_json::Value,
    pub signature_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoogleServiceAccountJson {
    #[serde(rename = "type", default)]
    pub account_type: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub private_key_id: Option<String>,
    pub private_key: String,
    pub client_email: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub token_uri: Option<String>,
}

impl AppStoreConnectJwtConfig {
    pub fn build_header_and_claims(
        &self,
    ) -> Result<(JwtHeader, AppStoreConnectClaims), FastlaneError> {
        if self.key_id.trim().is_empty() {
            return Err(FastlaneError::ApiError {
                message: "App Store Connect key_id must not be empty".to_string(),
            });
        }
        if self.issuer_id.trim().is_empty() {
            return Err(FastlaneError::ApiError {
                message: "App Store Connect issuer_id must not be empty".to_string(),
            });
        }
        if self.ttl_seconds == 0 || self.ttl_seconds > APP_STORE_CONNECT_MAX_TTL_SECS {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "App Store Connect JWT ttl_seconds must be in 1..={APP_STORE_CONNECT_MAX_TTL_SECS}, got {}",
                    self.ttl_seconds
                ),
            });
        }

        let header = JwtHeader {
            alg: "ES256".to_string(),
            kid: Some(self.key_id.clone()),
            typ: "JWT".to_string(),
        };
        let claims = AppStoreConnectClaims {
            aud: APP_STORE_CONNECT_AUDIENCE.to_string(),
            exp: self.issued_at.saturating_add(self.ttl_seconds),
            iat: self.issued_at,
            iss: self.issuer_id.clone(),
            scope: self.scope.clone(),
        };
        Ok((header, claims))
    }

    pub fn build_signing_input(&self) -> Result<String, FastlaneError> {
        let (header, claims) = self.build_header_and_claims()?;
        let header_json = serde_json::to_vec(&header)?;
        let claims_json = serde_json::to_vec(&claims)?;
        Ok(format!(
            "{}.{}",
            base64url_encode(&header_json),
            base64url_encode(&claims_json)
        ))
    }

    /// Assemble a signed JWT given a raw 64-byte ES256 (R || S) signature.
    pub fn build_token_with_signature(&self, raw_rs_sig: &[u8]) -> Result<String, FastlaneError> {
        if raw_rs_sig.len() != 64 {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "ES256 raw R||S signature must be 64 bytes, got {}",
                    raw_rs_sig.len()
                ),
            });
        }
        let signing_input = self.build_signing_input()?;
        Ok(format!("{signing_input}.{}", base64url_encode(raw_rs_sig)))
    }

    /// Sign a real RFC 7515 ES256 (ECDSA P-256 + SHA-256) JWT using a real Apple `.p8` PKCS#8 PEM private key.
    pub fn sign_es256_pem(&self, p8_private_key_pem: &str) -> Result<String, FastlaneError> {
        let signing_input = self.build_signing_input()?;
        let raw_rs_sig = es256_sign_p8_pem(p8_private_key_pem, signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", base64url_encode(&raw_rs_sig)))
    }

    /// Build a deterministic 3-part ES256-shaped JWT using a deterministic 64-byte signature
    /// derived from `key_material` for dry-runs and static HTTP mock verification.
    pub fn build_deterministic_token(&self, key_material: &[u8]) -> Result<String, FastlaneError> {
        let signing_input = self.build_signing_input()?;
        let r = hmac_sha256(key_material, signing_input.as_bytes());
        let mut s_input = Vec::with_capacity(signing_input.len() + 32);
        s_input.extend_from_slice(signing_input.as_bytes());
        s_input.extend_from_slice(&r);
        let s = hmac_sha256(key_material, &s_input);
        let mut sig = [0u8; 64];
        if let Some(left) = sig.get_mut(..32) {
            left.copy_from_slice(&r);
        }
        if let Some(right) = sig.get_mut(32..64) {
            right.copy_from_slice(&s);
        }
        self.build_token_with_signature(&sig)
    }
}

pub fn decode_jwt(token: &str) -> Result<DecodedJwt, FastlaneError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "JWT must have 3 dot-separated segments, found {}",
                parts.len()
            ),
        });
    }
    let header_bytes = base64url_decode(parts.first().copied().unwrap_or(""))?;
    let claims_bytes = base64url_decode(parts.get(1).copied().unwrap_or(""))?;
    let sig_bytes = base64url_decode(parts.get(2).copied().unwrap_or(""))?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)?;
    let claims: serde_json::Value = serde_json::from_slice(&claims_bytes)?;
    Ok(DecodedJwt {
        header,
        claims,
        signature_len: sig_bytes.len(),
    })
}

/// Cryptographically verify an RFC 7515 ES256 JWT against a P-256 SPKI PEM public key.
pub fn verify_es256_jwt(token: &str, public_key_pem: &str) -> Result<DecodedJwt, FastlaneError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "JWT must have 3 dot-separated segments, found {}",
                parts.len()
            ),
        });
    }
    let h_part = parts.first().copied().unwrap_or("");
    let c_part = parts.get(1).copied().unwrap_or("");
    let s_part = parts.get(2).copied().unwrap_or("");
    let decoded = decode_jwt(token)?;
    if decoded
        .header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        != Some("ES256")
    {
        return Err(FastlaneError::CryptoError {
            message: "JWT header alg is not ES256".to_string(),
        });
    }
    let sig_bytes = base64url_decode(s_part)?;
    if sig_bytes.len() != 64 {
        return Err(FastlaneError::CryptoError {
            message: format!("ES256 signature must be 64 bytes, got {}", sig_bytes.len()),
        });
    }
    let signing_input = format!("{h_part}.{c_part}");
    es256_verify_pem(public_key_pem, signing_input.as_bytes(), &sig_bytes)?;
    Ok(decoded)
}

/// Cryptographically verify an RFC 7515 RS256 JWT against an RSA SPKI/PKCS#1 PEM public key.
pub fn verify_rs256_jwt(token: &str, public_key_pem: &str) -> Result<DecodedJwt, FastlaneError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(FastlaneError::ApiError {
            message: format!(
                "JWT must have 3 dot-separated segments, found {}",
                parts.len()
            ),
        });
    }
    let h_part = parts.first().copied().unwrap_or("");
    let c_part = parts.get(1).copied().unwrap_or("");
    let s_part = parts.get(2).copied().unwrap_or("");
    let decoded = decode_jwt(token)?;
    if decoded
        .header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        != Some("RS256")
    {
        return Err(FastlaneError::CryptoError {
            message: "JWT header alg is not RS256".to_string(),
        });
    }
    let sig_bytes = base64url_decode(s_part)?;
    let signing_input = format!("{h_part}.{c_part}");
    rs256_verify_pem(public_key_pem, signing_input.as_bytes(), &sig_bytes)?;
    Ok(decoded)
}

#[derive(Debug, Clone)]
pub struct AppStoreConnectClient {
    pub base_url: String,
    pub bearer_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFlightUploadParams {
    pub bundle_id: String,
    pub build_version: String,
    pub beta_group_id: Option<String>,
    pub whats_new: Option<String>,
    pub submit_for_review: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFlightWorkflowResult {
    pub app_id: String,
    pub build_id: String,
    pub responses: Vec<HttpResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkedTestFlightUploadParams {
    pub bundle_id: String,
    pub short_version: String,
    pub build_version: String,
    pub platform: String,
    pub file_name: String,
    pub payload: Vec<u8>,
    pub beta_group_id: Option<String>,
    pub whats_new: Option<String>,
    pub submit_for_review: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkedTestFlightResult {
    pub app_id: String,
    pub build_upload_id: String,
    pub file_id: String,
    pub build_id: String,
    pub chunks_uploaded: usize,
    pub total_bytes: usize,
    pub file_sha256: String,
    pub file_md5: String,
    pub responses: Vec<HttpResponse>,
}

fn ensure_http_2xx(step: &str, resp: &HttpResponse) -> Result<(), FastlaneError> {
    if (200..300).contains(&resp.status_code) {
        Ok(())
    } else {
        Err(FastlaneError::ApiError {
            message: format!(
                "{step} failed with HTTP {}: {}",
                resp.status_code, resp.body
            ),
        })
    }
}

impl AppStoreConnectClient {
    pub fn new(base_url: impl Into<String>, bearer_token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            bearer_token: bearer_token.into(),
        }
    }

    fn default_headers(&self) -> BTreeMap<String, String> {
        let mut h = BTreeMap::new();
        h.insert("Accept".to_string(), "application/json".to_string());
        h.insert(
            "Authorization".to_string(),
            format!("Bearer {}", self.bearer_token),
        );
        h.insert("Content-Type".to_string(), "application/json".to_string());
        h.insert(
            "User-Agent".to_string(),
            format!("fastlane-rs/{}", env!("CARGO_PKG_VERSION")),
        );
        h
    }

    pub fn lookup_app_request(&self, bundle_id: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            path: format!("/v1/apps?filter[bundleId]={bundle_id}"),
            headers: self.default_headers(),
            body: String::new(),
        }
    }

    pub fn list_builds_request(&self, app_id: &str, build_version: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            path: format!("/v1/builds?filter[app]={app_id}&filter[version]={build_version}"),
            headers: self.default_headers(),
            body: String::new(),
        }
    }

    pub fn create_build_upload_request(
        &self,
        app_id: &str,
        short_version: &str,
        build_version: &str,
        platform: &str,
    ) -> HttpRequest {
        let payload = json!({
            "data": {
                "attributes": {
                    "cfBundleShortVersionString": short_version,
                    "cfBundleVersion": build_version,
                    "platform": platform
                },
                "relationships": {
                    "app": {
                        "data": {
                            "id": app_id,
                            "type": "apps"
                        }
                    }
                },
                "type": "buildUploads"
            }
        });
        HttpRequest {
            method: "POST".to_string(),
            path: "/v1/buildUploads".to_string(),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    pub fn create_build_upload_file_request(
        &self,
        build_upload_id: &str,
        file_name: &str,
        file_size: usize,
    ) -> HttpRequest {
        let payload = json!({
            "data": {
                "attributes": {
                    "assetType": "ASSET",
                    "fileName": file_name,
                    "fileSize": file_size,
                    "uti": "com.apple.ipa"
                },
                "relationships": {
                    "buildUpload": {
                        "data": {
                            "id": build_upload_id,
                            "type": "buildUploads"
                        }
                    }
                },
                "type": "buildUploadFiles"
            }
        });
        HttpRequest {
            method: "POST".to_string(),
            path: "/v1/buildUploadFiles".to_string(),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    pub fn commit_build_upload_file_request(
        &self,
        file_id: &str,
        sha256_hex: &str,
        md5_hex: &str,
    ) -> HttpRequest {
        let payload = json!({
            "data": {
                "attributes": {
                    "sourceFileChecksums": {
                        "composite": {
                            "algorithm": "MD5",
                            "hash": md5_hex
                        },
                        "file": {
                            "algorithm": "SHA_256",
                            "hash": sha256_hex
                        }
                    },
                    "uploaded": true
                },
                "id": file_id,
                "type": "buildUploadFiles"
            }
        });
        HttpRequest {
            method: "PATCH".to_string(),
            path: format!("/v1/buildUploadFiles/{file_id}"),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    pub fn update_beta_localization_request(
        &self,
        localization_id: &str,
        whats_new: &str,
    ) -> HttpRequest {
        let payload = json!({
            "data": {
                "attributes": {
                    "whatsNew": whats_new
                },
                "id": localization_id,
                "type": "betaBuildLocalizations"
            }
        });
        HttpRequest {
            method: "PATCH".to_string(),
            path: format!("/v1/betaBuildLocalizations/{localization_id}"),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    pub fn add_build_to_beta_group_request(&self, group_id: &str, build_id: &str) -> HttpRequest {
        let payload = json!({
            "data": [
                {
                    "id": build_id,
                    "type": "builds"
                }
            ]
        });
        HttpRequest {
            method: "POST".to_string(),
            path: format!("/v1/betaGroups/{group_id}/relationships/builds"),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    pub fn submit_for_beta_review_request(&self, build_id: &str) -> HttpRequest {
        let payload = json!({
            "data": {
                "relationships": {
                    "build": {
                        "data": {
                            "id": build_id,
                            "type": "builds"
                        }
                    }
                },
                "type": "betaAppReviewSubmissions"
            }
        });
        HttpRequest {
            method: "POST".to_string(),
            path: "/v1/betaAppReviewSubmissions".to_string(),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    pub fn run_testflight_workflow(
        &self,
        params: &TestFlightUploadParams,
    ) -> Result<TestFlightWorkflowResult, FastlaneError> {
        let mut responses = Vec::new();

        // 1. Lookup app by bundleId
        let app_resp =
            send_http_request(&self.base_url, &self.lookup_app_request(&params.bundle_id))?;
        ensure_http_2xx("lookup_app", &app_resp)?;
        let app_json: serde_json::Value = serde_json::from_str(&app_resp.body)?;
        let app_id = app_json
            .pointer("/data/0/id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("app-default")
            .to_string();
        responses.push(app_resp);

        // 2. Lookup build by app + version
        let build_resp = send_http_request(
            &self.base_url,
            &self.list_builds_request(&app_id, &params.build_version),
        )?;
        ensure_http_2xx("list_builds", &build_resp)?;
        let build_json: serde_json::Value = serde_json::from_str(&build_resp.body)?;
        let build_id = build_json
            .pointer("/data/0/id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("build-default")
            .to_string();
        let loc_id = build_json
            .pointer("/data/0/relationships/betaBuildLocalizations/data/0/id")
            .and_then(serde_json::Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| format!("{build_id}-en-US"));
        responses.push(build_resp);

        // 3. Optional changelog update
        if let Some(ref notes) = params.whats_new {
            let loc_resp = send_http_request(
                &self.base_url,
                &self.update_beta_localization_request(&loc_id, notes),
            )?;
            ensure_http_2xx("update_beta_localization", &loc_resp)?;
            responses.push(loc_resp);
        }

        // 4. Optional beta group assignment
        if let Some(ref group_id) = params.beta_group_id {
            let group_resp = send_http_request(
                &self.base_url,
                &self.add_build_to_beta_group_request(group_id, &build_id),
            )?;
            ensure_http_2xx("add_build_to_beta_group", &group_resp)?;
            responses.push(group_resp);
        }

        // 5. Optional beta app review submission
        if params.submit_for_review {
            let review_resp = send_http_request(
                &self.base_url,
                &self.submit_for_beta_review_request(&build_id),
            )?;
            ensure_http_2xx("submit_for_beta_review", &review_resp)?;
            responses.push(review_resp);
        }

        Ok(TestFlightWorkflowResult {
            app_id,
            build_id,
            responses,
        })
    }

    /// Execute the full multi-step App Store Connect Build Upload protocol:
    /// 1. Lookup app by bundleId
    /// 2. Reserve `buildUploads` record
    /// 3. Reserve `buildUploadFiles` and receive `uploadOperations`
    /// 4. Upload each binary chunk with `Content-MD5`, `X-Checksum-MD5`, `X-Checksum-SHA256`, `Content-Range`
    /// 5. Commit `buildUploadFiles` with full-file SHA-256 and MD5 checksums
    /// 6. Update beta localization (`whatsNew`), assign to TestFlight beta group, and optionally submit for review
    pub fn run_chunked_testflight_upload(
        &self,
        params: &ChunkedTestFlightUploadParams,
    ) -> Result<ChunkedTestFlightResult, FastlaneError> {
        let mut responses = Vec::new();
        let total_bytes = params.payload.len();
        let file_sha256 = hex_encode(&sha256(&params.payload));
        let file_md5 = hex_encode(&md5_digest(&params.payload));

        // 1. Lookup app
        let app_resp =
            send_http_request(&self.base_url, &self.lookup_app_request(&params.bundle_id))?;
        ensure_http_2xx("lookup_app", &app_resp)?;
        let app_json: serde_json::Value = serde_json::from_str(&app_resp.body)?;
        let app_id = app_json
            .pointer("/data/0/id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| FastlaneError::ApiError {
                message: "lookup_app response missing /data/0/id".to_string(),
            })?
            .to_string();
        responses.push(app_resp);

        // 2. Reserve buildUploads
        let bu_resp = send_http_request(
            &self.base_url,
            &self.create_build_upload_request(
                &app_id,
                &params.short_version,
                &params.build_version,
                &params.platform,
            ),
        )?;
        ensure_http_2xx("create_build_upload", &bu_resp)?;
        let bu_json: serde_json::Value = serde_json::from_str(&bu_resp.body)?;
        let build_upload_id = bu_json
            .pointer("/data/id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| FastlaneError::ApiError {
                message: "create_build_upload response missing /data/id".to_string(),
            })?
            .to_string();
        responses.push(bu_resp);

        // 3. Reserve buildUploadFiles & extract uploadOperations
        let file_resp = send_http_request(
            &self.base_url,
            &self.create_build_upload_file_request(
                &build_upload_id,
                &params.file_name,
                total_bytes,
            ),
        )?;
        ensure_http_2xx("create_build_upload_file", &file_resp)?;
        let file_json: serde_json::Value = serde_json::from_str(&file_resp.body)?;
        let file_id = file_json
            .pointer("/data/id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| FastlaneError::ApiError {
                message: "create_build_upload_file response missing /data/id".to_string(),
            })?
            .to_string();
        let ops = file_json
            .pointer("/data/attributes/uploadOperations")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| FastlaneError::ApiError {
                message: "create_build_upload_file response missing uploadOperations".to_string(),
            })?
            .clone();
        responses.push(file_resp);

        // 4. Upload each binary chunk with MD5 & SHA-256 checksums
        let mut chunks_uploaded = 0usize;
        for op in &ops {
            let method = op
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("PUT");
            let url = op
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| FastlaneError::ApiError {
                    message: "uploadOperation missing url".to_string(),
                })?;
            let offset = op
                .get("offset")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as usize;
            let length = op
                .get("length")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as usize;
            let end = offset.saturating_add(length);
            let slice = params
                .payload
                .get(offset..end)
                .ok_or_else(|| FastlaneError::ApiError {
                    message: format!(
                        "uploadOperation range {offset}..{end} out of bounds for payload len {total_bytes}"
                    ),
                })?;

            let chunk_md5_raw = md5_digest(slice);
            let chunk_md5_b64 = base64_encode(&chunk_md5_raw);
            let chunk_md5_hex = hex_encode(&chunk_md5_raw);
            let chunk_sha256_hex = hex_encode(&sha256(slice));

            let mut headers = BTreeMap::new();
            headers.insert(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            );
            headers.insert("Content-MD5".to_string(), chunk_md5_b64);
            headers.insert("X-Checksum-MD5".to_string(), chunk_md5_hex);
            headers.insert("X-Checksum-SHA256".to_string(), chunk_sha256_hex);
            if !slice.is_empty() {
                headers.insert(
                    "Content-Range".to_string(),
                    format!("bytes {offset}-{}/{total_bytes}", end.saturating_sub(1)),
                );
            }
            if let Some(req_headers) = op
                .get("requestHeaders")
                .and_then(serde_json::Value::as_array)
            {
                for h in req_headers {
                    if let (Some(name), Some(val)) = (
                        h.get("name").and_then(serde_json::Value::as_str),
                        h.get("value").and_then(serde_json::Value::as_str),
                    ) {
                        headers.insert(name.to_string(), val.to_string());
                    }
                }
            }

            let (target_base, target_path) = if url.starts_with("http://") {
                split_http_url(url)?
            } else {
                (self.base_url.clone(), url.to_string())
            };

            let chunk_resp =
                send_http_request_binary(&target_base, method, &target_path, &headers, slice)?;
            ensure_http_2xx("upload_chunk", &chunk_resp)?;
            responses.push(chunk_resp);
            chunks_uploaded += 1;
        }

        // 5. Commit upload file with full-file checksums
        let commit_resp = send_http_request(
            &self.base_url,
            &self.commit_build_upload_file_request(&file_id, &file_sha256, &file_md5),
        )?;
        ensure_http_2xx("commit_build_upload_file", &commit_resp)?;
        let commit_json: serde_json::Value = serde_json::from_str(&commit_resp.body)?;
        let build_id = commit_json
            .pointer("/data/relationships/build/data/id")
            .or_else(|| commit_json.pointer("/data/attributes/buildId"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("build-committed")
            .to_string();
        responses.push(commit_resp);

        // 6. Optional beta localization update
        if let Some(ref notes) = params.whats_new {
            let loc_id = format!("{build_id}-en-US");
            let loc_resp = send_http_request(
                &self.base_url,
                &self.update_beta_localization_request(&loc_id, notes),
            )?;
            ensure_http_2xx("update_beta_localization", &loc_resp)?;
            responses.push(loc_resp);
        }

        // 7. Optional TestFlight beta group assignment
        if let Some(ref group_id) = params.beta_group_id {
            let group_resp = send_http_request(
                &self.base_url,
                &self.add_build_to_beta_group_request(group_id, &build_id),
            )?;
            ensure_http_2xx("add_build_to_beta_group", &group_resp)?;
            responses.push(group_resp);
        }

        // 8. Optional beta app review submission
        if params.submit_for_review {
            let review_resp = send_http_request(
                &self.base_url,
                &self.submit_for_beta_review_request(&build_id),
            )?;
            ensure_http_2xx("submit_for_beta_review", &review_resp)?;
            responses.push(review_resp);
        }

        Ok(ChunkedTestFlightResult {
            app_id,
            build_upload_id,
            file_id,
            build_id,
            chunks_uploaded,
            total_bytes,
            file_sha256,
            file_md5,
            responses,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GooglePlayServiceAccountJwt {
    pub client_email: String,
    pub issued_at: u64,
    pub ttl_seconds: u64,
}

impl GoogleServiceAccountJson {
    pub fn from_json_str(json: &str) -> Result<Self, FastlaneError> {
        let sa: Self = serde_json::from_str(json)?;
        if sa.client_email.trim().is_empty() {
            return Err(FastlaneError::ApiError {
                message: "service-account.json missing client_email".to_string(),
            });
        }
        if sa.private_key.trim().is_empty() {
            return Err(FastlaneError::ApiError {
                message: "service-account.json missing private_key".to_string(),
            });
        }
        Ok(sa)
    }

    pub fn sign_oauth_assertion(
        &self,
        issued_at: u64,
        ttl_seconds: u64,
    ) -> Result<String, FastlaneError> {
        let jwt = GooglePlayServiceAccountJwt {
            client_email: self.client_email.clone(),
            issued_at,
            ttl_seconds,
        };
        jwt.sign_rs256_pem_with_kid(&self.private_key, self.private_key_id.as_deref())
    }

    pub fn exchange_oauth_token(
        &self,
        token_base_url: &str,
        issued_at: u64,
        ttl_seconds: u64,
    ) -> Result<OAuthTokenResponse, FastlaneError> {
        let jwt = GooglePlayServiceAccountJwt {
            client_email: self.client_email.clone(),
            issued_at,
            ttl_seconds,
        };
        let assertion =
            jwt.sign_rs256_pem_with_kid(&self.private_key, self.private_key_id.as_deref())?;
        let req = jwt.build_token_exchange_request(&assertion);
        let resp = send_http_request(token_base_url, &req)?;
        ensure_http_2xx("oauth2_token_exchange", &resp)?;
        let parsed: OAuthTokenResponse = serde_json::from_str(&resp.body)?;
        Ok(parsed)
    }
}

impl GooglePlayServiceAccountJwt {
    pub fn build_assertion_signing_input(&self) -> Result<String, FastlaneError> {
        self.build_assertion_signing_input_with_kid(None)
    }

    pub fn build_assertion_signing_input_with_kid(
        &self,
        kid: Option<&str>,
    ) -> Result<String, FastlaneError> {
        if self.client_email.trim().is_empty() {
            return Err(FastlaneError::ApiError {
                message: "Google Play service account client_email must not be empty".to_string(),
            });
        }
        if self.ttl_seconds == 0 || self.ttl_seconds > 3600 {
            return Err(FastlaneError::ApiError {
                message: format!(
                    "Google OAuth2 JWT ttl_seconds must be in 1..=3600, got {}",
                    self.ttl_seconds
                ),
            });
        }
        let header = JwtHeader {
            alg: "RS256".to_string(),
            kid: kid.map(String::from),
            typ: "JWT".to_string(),
        };
        let claims = json!({
            "aud": GOOGLE_OAUTH_TOKEN_URL,
            "exp": self.issued_at.saturating_add(self.ttl_seconds),
            "iat": self.issued_at,
            "iss": self.client_email,
            "scope": GOOGLE_PLAY_SCOPE
        });
        Ok(format!(
            "{}.{}",
            base64url_encode(&serde_json::to_vec(&header)?),
            base64url_encode(&serde_json::to_vec(&claims)?)
        ))
    }

    /// Sign a real RFC 7515 RS256 OAuth2 service-account JWT assertion using an RSA PEM private key.
    pub fn sign_rs256_pem(&self, private_key_pem: &str) -> Result<String, FastlaneError> {
        self.sign_rs256_pem_with_kid(private_key_pem, None)
    }

    pub fn sign_rs256_pem_with_kid(
        &self,
        private_key_pem: &str,
        kid: Option<&str>,
    ) -> Result<String, FastlaneError> {
        let signing_input = self.build_assertion_signing_input_with_kid(kid)?;
        let sig = rs256_sign_pem(private_key_pem, signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", base64url_encode(&sig)))
    }

    /// Sign an RS256 assertion and exchange it at `base_url/token` for an OAuth2 access token.
    pub fn exchange_token(
        &self,
        base_url: &str,
        private_key_pem: &str,
    ) -> Result<OAuthTokenResponse, FastlaneError> {
        let assertion = self.sign_rs256_pem(private_key_pem)?;
        let req = self.build_token_exchange_request(&assertion);
        let resp = send_http_request(base_url, &req)?;
        ensure_http_2xx("oauth2_token_exchange", &resp)?;
        let token: OAuthTokenResponse = serde_json::from_str(&resp.body)?;
        Ok(token)
    }

    pub fn build_token_exchange_request(&self, assertion_jwt: &str) -> HttpRequest {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        );
        headers.insert("Accept".to_string(), "application/json".to_string());
        HttpRequest {
            method: "POST".to_string(),
            path: "/token".to_string(),
            headers,
            body: format!(
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion={assertion_jwt}"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayTrackRelease {
    pub name: String,
    pub status: String,
    pub version_codes: Vec<String>,
    pub release_notes: BTreeMap<String, String>,
    pub rollout_fraction: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayUploadParams {
    pub package_name: String,
    pub track: String,
    pub artifact_path: String,
    pub release: PlayTrackRelease,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayWorkflowResult {
    pub edit_id: String,
    pub uploaded_version_code: Option<i64>,
    pub responses: Vec<HttpResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayBinaryReleaseParams {
    pub package_name: String,
    pub track: String,
    pub aab_bytes: Vec<u8>,
    pub release: PlayTrackRelease,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayBinaryReleaseResult {
    pub edit_id: String,
    pub uploaded_version_code: i64,
    pub uploaded_sha256: String,
    pub committed: bool,
    pub responses: Vec<HttpResponse>,
}

#[derive(Debug, Clone)]
pub struct GooglePlayClient {
    pub base_url: String,
    pub access_token: String,
}

impl GooglePlayClient {
    pub fn new(base_url: impl Into<String>, access_token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            access_token: access_token.into(),
        }
    }

    fn default_headers(&self) -> BTreeMap<String, String> {
        let mut h = BTreeMap::new();
        h.insert("Accept".to_string(), "application/json".to_string());
        h.insert(
            "Authorization".to_string(),
            format!("Bearer {}", self.access_token),
        );
        h.insert("Content-Type".to_string(), "application/json".to_string());
        h.insert(
            "User-Agent".to_string(),
            format!("fastlane-rs/{}", env!("CARGO_PKG_VERSION")),
        );
        h
    }

    pub fn create_edit_request(&self, package_name: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            path: format!("/androidpublisher/v3/applications/{package_name}/edits"),
            headers: self.default_headers(),
            body: "{}".to_string(),
        }
    }

    pub fn upload_bundle_request(
        &self,
        package_name: &str,
        edit_id: &str,
        artifact_path: &str,
    ) -> HttpRequest {
        let mut headers = self.default_headers();
        headers.insert(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        );
        let payload = json!({
            "artifactPath": artifact_path,
            "format": "aab"
        });
        HttpRequest {
            method: "POST".to_string(),
            path: format!(
                "/upload/androidpublisher/v3/applications/{package_name}/edits/{edit_id}/bundles?uploadType=media"
            ),
            headers,
            body: payload.to_string(),
        }
    }

    pub fn update_track_request(
        &self,
        package_name: &str,
        edit_id: &str,
        track: &str,
        release: &PlayTrackRelease,
    ) -> HttpRequest {
        let notes: Vec<serde_json::Value> = release
            .release_notes
            .iter()
            .map(|(lang, text)| json!({ "language": lang, "text": text }))
            .collect();

        let mut release_obj = serde_json::Map::new();
        release_obj.insert("name".to_string(), json!(release.name));
        if !notes.is_empty() {
            release_obj.insert("releaseNotes".to_string(), json!(notes));
        }
        release_obj.insert("status".to_string(), json!(release.status));
        if let Some(ref frac) = release.rollout_fraction {
            if let Ok(parsed) = frac.parse::<f64>() {
                release_obj.insert("userFraction".to_string(), json!(parsed));
            }
        }
        release_obj.insert("versionCodes".to_string(), json!(release.version_codes));

        let payload = json!({
            "releases": [serde_json::Value::Object(release_obj)],
            "track": track
        });

        HttpRequest {
            method: "PUT".to_string(),
            path: format!(
                "/androidpublisher/v3/applications/{package_name}/edits/{edit_id}/tracks/{track}"
            ),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    pub fn commit_edit_request(&self, package_name: &str, edit_id: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            path: format!(
                "/androidpublisher/v3/applications/{package_name}/edits/{edit_id}:commit"
            ),
            headers: self.default_headers(),
            body: String::new(),
        }
    }

    pub fn run_play_release_workflow(
        &self,
        params: &PlayUploadParams,
    ) -> Result<PlayWorkflowResult, FastlaneError> {
        let mut responses = Vec::new();

        // 1. Create edit
        let edit_resp = send_http_request(
            &self.base_url,
            &self.create_edit_request(&params.package_name),
        )?;
        ensure_http_2xx("edits.insert", &edit_resp)?;
        let edit_json: serde_json::Value = serde_json::from_str(&edit_resp.body)?;
        let edit_id = edit_json
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("edit-1")
            .to_string();
        responses.push(edit_resp);

        // 2. Upload bundle
        let upload_resp = send_http_request(
            &self.base_url,
            &self.upload_bundle_request(&params.package_name, &edit_id, &params.artifact_path),
        )?;
        ensure_http_2xx("bundles.upload", &upload_resp)?;
        let upload_json: serde_json::Value = serde_json::from_str(&upload_resp.body)?;
        let uploaded_version_code = upload_json
            .get("versionCode")
            .and_then(serde_json::Value::as_i64);
        responses.push(upload_resp);

        // 3. Update track
        let mut release = params.release.clone();
        if release.version_codes.is_empty() {
            if let Some(vc) = uploaded_version_code {
                release.version_codes.push(vc.to_string());
            }
        }
        let track_resp = send_http_request(
            &self.base_url,
            &self.update_track_request(&params.package_name, &edit_id, &params.track, &release),
        )?;
        ensure_http_2xx("tracks.update", &track_resp)?;
        responses.push(track_resp);

        // 4. Commit edit
        let commit_resp = send_http_request(
            &self.base_url,
            &self.commit_edit_request(&params.package_name, &edit_id),
        )?;
        ensure_http_2xx("edits.commit", &commit_resp)?;
        responses.push(commit_resp);

        Ok(PlayWorkflowResult {
            edit_id,
            uploaded_version_code,
            responses,
        })
    }

    /// Execute the full multi-step Google Play Developer API binary AAB upload & release flow:
    /// `edits.insert` -> raw binary `bundles.upload` with SHA-256 & MD5 checksums ->
    /// `tracks.update` (staged rollout `userFraction`, per-locale releaseNotes) -> `edits.commit`.
    pub fn run_binary_play_release(
        &self,
        params: &PlayBinaryReleaseParams,
    ) -> Result<PlayBinaryReleaseResult, FastlaneError> {
        let mut responses = Vec::new();
        let bundle_sha256 = hex_encode(&sha256(&params.aab_bytes));
        let bundle_md5_b64 = base64_encode(&md5_digest(&params.aab_bytes));

        // 1. edits.insert
        let edit_resp = send_http_request(
            &self.base_url,
            &self.create_edit_request(&params.package_name),
        )?;
        ensure_http_2xx("edits.insert", &edit_resp)?;
        let edit_json: serde_json::Value = serde_json::from_str(&edit_resp.body)?;
        let edit_id = edit_json
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| FastlaneError::ApiError {
                message: "edits.insert response missing id".to_string(),
            })?
            .to_string();
        responses.push(edit_resp);

        // 2. bundles.upload (raw binary AAB with checksum headers)
        let mut upload_headers = self.default_headers();
        upload_headers.insert(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        );
        upload_headers.insert("X-Upload-Content-SHA256".to_string(), bundle_sha256.clone());
        upload_headers.insert("Content-MD5".to_string(), bundle_md5_b64);

        let upload_path = format!(
            "/upload/androidpublisher/v3/applications/{}/edits/{edit_id}/bundles?uploadType=media",
            params.package_name
        );
        let upload_resp = send_http_request_binary(
            &self.base_url,
            "POST",
            &upload_path,
            &upload_headers,
            &params.aab_bytes,
        )?;
        ensure_http_2xx("bundles.upload", &upload_resp)?;
        let upload_json: serde_json::Value = serde_json::from_str(&upload_resp.body)?;
        let uploaded_version_code = upload_json
            .get("versionCode")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| FastlaneError::ApiError {
                message: "bundles.upload response missing versionCode".to_string(),
            })?;
        let server_sha = upload_json
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&bundle_sha256)
            .to_string();
        responses.push(upload_resp);

        // 3. tracks.update
        let mut release = params.release.clone();
        if release.version_codes.is_empty() {
            release
                .version_codes
                .push(uploaded_version_code.to_string());
        }
        let track_resp = send_http_request(
            &self.base_url,
            &self.update_track_request(&params.package_name, &edit_id, &params.track, &release),
        )?;
        ensure_http_2xx("tracks.update", &track_resp)?;
        responses.push(track_resp);

        // 4. edits.commit
        let commit_resp = send_http_request(
            &self.base_url,
            &self.commit_edit_request(&params.package_name, &edit_id),
        )?;
        ensure_http_2xx("edits.commit", &commit_resp)?;
        responses.push(commit_resp);

        Ok(PlayBinaryReleaseResult {
            edit_id,
            uploaded_version_code,
            uploaded_sha256: server_sha,
            committed: true,
            responses,
        })
    }
}

// ---------------------------------------------------------------------------
// Stateful Local HTTP Mock Servers (TestFlight Chunked + Google Play OAuth/Edits)
// ---------------------------------------------------------------------------

struct AscMockState {
    expected_public_key_pem: Option<String>,
    chunk_size: usize,
    apps: BTreeMap<String, String>,
    uploads: BTreeMap<String, String>,
    files: BTreeMap<String, AscMockFileState>,
    committed_builds: BTreeSet<String>,
    beta_groups: BTreeMap<String, Vec<String>>,
    next_seq: u64,
}

struct AscMockFileState {
    expected_size: usize,
    buffer: Vec<u8>,
    uploaded_chunks: BTreeSet<usize>,
    expected_chunks: usize,
    committed: bool,
}

/// Start a stateful local HTTP mock server implementing the App Store Connect chunked TestFlight
/// upload protocol, optional real ES256 JWT cryptographic verification, per-chunk MD5/SHA-256
/// verification, and full-file reassembly checksum validation on commit.
pub fn start_stateful_asc_mock(
    expected_public_key_pem: Option<String>,
    chunk_size: usize,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut state = AscMockState {
        expected_public_key_pem,
        chunk_size: chunk_size.max(1),
        apps: BTreeMap::new(),
        uploads: BTreeMap::new(),
        files: BTreeMap::new(),
        committed_builds: BTreeSet::new(),
        beta_groups: BTreeMap::new(),
        next_seq: 1,
    };

    RecordingMockServer::start_with_handler(move |rec| {
        // Chunk upload endpoints simulate Apple's pre-signed storage URLs (no Bearer token required)
        if rec.method == "PUT" && rec.path.starts_with("/upload-chunks/") {
            let tail = rec.path.strip_prefix("/upload-chunks/").unwrap_or("");
            let Some((file_id, chunk_str)) = tail.split_once('/') else {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid chunk URL" }),
                );
            };
            let Ok(chunk_idx) = chunk_str.parse::<usize>() else {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid chunk index" }),
                );
            };
            let Some(file_state) = state.files.get_mut(file_id) else {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": "unknown upload file" }),
                );
            };

            // Verify per-chunk MD5 & SHA-256 checksums
            let actual_md5_raw = md5_digest(&rec.raw_body);
            let actual_md5_b64 = base64_encode(&actual_md5_raw);
            let actual_sha_hex = hex_encode(&sha256(&rec.raw_body));
            if rec.headers.get("content-md5").map(String::as_str) != Some(actual_md5_b64.as_str()) {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "chunk Content-MD5 mismatch" }),
                );
            }
            if rec.headers.get("x-checksum-sha256").map(String::as_str)
                != Some(actual_sha_hex.as_str())
            {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "chunk X-Checksum-SHA256 mismatch" }),
                );
            }

            let offset = chunk_idx.saturating_mul(state.chunk_size);
            let end = offset.saturating_add(rec.raw_body.len());
            if end > file_state.expected_size {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "chunk exceeds fileSize" }),
                );
            }
            if let Some(dest) = file_state.buffer.get_mut(offset..end) {
                dest.copy_from_slice(&rec.raw_body);
            }
            file_state.uploaded_chunks.insert(chunk_idx);
            return MockRouteResponse::ok_json(json!({
                "chunk": chunk_idx,
                "received": rec.raw_body.len(),
                "sha256": actual_sha_hex
            }));
        }

        // All /v1/* endpoints require valid ES256 Bearer JWT
        if let Some(ref pub_pem) = state.expected_public_key_pem {
            let auth = rec
                .headers
                .get("authorization")
                .map(String::as_str)
                .unwrap_or("");
            let Some(token) = auth.strip_prefix("Bearer ") else {
                return MockRouteResponse::status_json(
                    401,
                    json!({ "error": "missing Bearer token" }),
                );
            };
            if verify_es256_jwt(token, pub_pem).is_err() {
                return MockRouteResponse::status_json(
                    401,
                    json!({ "error": "invalid ES256 JWT signature" }),
                );
            }
        }

        // 1. GET /v1/apps?filter[bundleId]=...
        if rec.method == "GET" && rec.path.starts_with("/v1/apps?filter[bundleId]=") {
            let bundle_id = rec
                .path
                .strip_prefix("/v1/apps?filter[bundleId]=")
                .unwrap_or("")
                .to_string();
            let app_id = state
                .apps
                .entry(bundle_id.clone())
                .or_insert_with(|| {
                    let id = format!("app-{}", state.next_seq);
                    state.next_seq += 1;
                    id
                })
                .clone();
            return MockRouteResponse::ok_json(json!({
                "data": [{ "id": app_id, "type": "apps", "attributes": { "bundleId": bundle_id } }]
            }));
        }

        // 2. POST /v1/buildUploads
        if rec.method == "POST" && rec.path == "/v1/buildUploads" {
            let app_id = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/relationships/app/data/id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if app_id.is_empty() {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "missing app relationship" }),
                );
            }
            let bu_id = format!("bu-{}", state.next_seq);
            state.next_seq += 1;
            state.uploads.insert(bu_id.clone(), app_id);
            return MockRouteResponse::created_json(json!({
                "data": { "id": bu_id, "type": "buildUploads" }
            }));
        }

        // 3. POST /v1/buildUploadFiles
        if rec.method == "POST" && rec.path == "/v1/buildUploadFiles" {
            let bu_id = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/relationships/buildUpload/data/id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if !state.uploads.contains_key(bu_id) {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": "unknown buildUpload" }),
                );
            }
            let file_size = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/fileSize"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as usize;
            let file_id = format!("file-{}", state.next_seq);
            state.next_seq += 1;

            let mut ops = Vec::new();
            let mut offset = 0usize;
            let mut idx = 0usize;
            if file_size == 0 {
                ops.push(json!({
                    "method": "PUT",
                    "url": format!("/upload-chunks/{file_id}/0"),
                    "offset": 0,
                    "length": 0,
                    "requestHeaders": []
                }));
                idx = 1;
            } else {
                while offset < file_size {
                    let len = (file_size - offset).min(state.chunk_size);
                    ops.push(json!({
                        "method": "PUT",
                        "url": format!("/upload-chunks/{file_id}/{idx}"),
                        "offset": offset,
                        "length": len,
                        "requestHeaders": [
                            { "name": "X-Chunk-Index", "value": idx.to_string() }
                        ]
                    }));
                    offset += len;
                    idx += 1;
                }
            }

            state.files.insert(
                file_id.clone(),
                AscMockFileState {
                    expected_size: file_size,
                    buffer: vec![0u8; file_size],
                    uploaded_chunks: BTreeSet::new(),
                    expected_chunks: idx,
                    committed: false,
                },
            );

            return MockRouteResponse::created_json(json!({
                "data": {
                    "id": file_id,
                    "type": "buildUploadFiles",
                    "attributes": {
                        "uploadOperations": ops
                    }
                }
            }));
        }

        // 4. PATCH /v1/buildUploadFiles/{file_id} (commit)
        if rec.method == "PATCH" && rec.path.starts_with("/v1/buildUploadFiles/") {
            let file_id = rec.path.strip_prefix("/v1/buildUploadFiles/").unwrap_or("");
            let Some(file_state) = state.files.get_mut(file_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "unknown file_id" }));
            };
            if file_state.committed {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": "file already committed" }),
                );
            }
            if file_state.uploaded_chunks.len() != file_state.expected_chunks {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": "cannot commit before all chunks are uploaded" }),
                );
            }
            let expected_sha = hex_encode(&sha256(&file_state.buffer));
            let expected_md5 = hex_encode(&md5_digest(&file_state.buffer));
            let got_sha = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/sourceFileChecksums/file/hash"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let got_md5 = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/sourceFileChecksums/composite/hash"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if got_sha != expected_sha || got_md5 != expected_md5 {
                return MockRouteResponse::status_json(
                    422,
                    json!({ "error": "reassembled file checksum mismatch" }),
                );
            }
            file_state.committed = true;
            let build_id = format!("build-{}", state.next_seq);
            state.next_seq += 1;
            state.committed_builds.insert(build_id.clone());
            return MockRouteResponse::ok_json(json!({
                "data": {
                    "id": file_id,
                    "type": "buildUploadFiles",
                    "attributes": { "uploaded": true, "buildId": build_id },
                    "relationships": {
                        "build": { "data": { "id": build_id, "type": "builds" } }
                    }
                }
            }));
        }

        // 5. PATCH /v1/betaBuildLocalizations/{loc_id}
        if rec.method == "PATCH" && rec.path.starts_with("/v1/betaBuildLocalizations/") {
            let loc_id = rec
                .path
                .strip_prefix("/v1/betaBuildLocalizations/")
                .unwrap_or("");
            return MockRouteResponse::ok_json(json!({
                "data": { "id": loc_id, "type": "betaBuildLocalizations" }
            }));
        }

        // 6. POST /v1/betaGroups/{group_id}/relationships/builds
        if rec.method == "POST"
            && rec.path.starts_with("/v1/betaGroups/")
            && rec.path.ends_with("/relationships/builds")
        {
            let group_id = rec
                .path
                .strip_prefix("/v1/betaGroups/")
                .and_then(|s| s.strip_suffix("/relationships/builds"))
                .unwrap_or("")
                .to_string();
            let build_id = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/0/id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if !state.committed_builds.contains(&build_id) {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": "cannot assign uncommitted build to beta group" }),
                );
            }
            state
                .beta_groups
                .entry(group_id)
                .or_default()
                .push(build_id);
            return MockRouteResponse::status_json(204, json!({}));
        }

        // 7. POST /v1/betaAppReviewSubmissions
        if rec.method == "POST" && rec.path == "/v1/betaAppReviewSubmissions" {
            let sub_id = format!("sub-{}", state.next_seq);
            state.next_seq += 1;
            return MockRouteResponse::created_json(json!({
                "data": { "id": sub_id, "type": "betaAppReviewSubmissions" }
            }));
        }

        MockRouteResponse::status_json(
            404,
            json!({ "error": format!("unhandled route {} {}", rec.method, rec.path) }),
        )
    })
}

struct GplayEditState {
    package_name: String,
    uploaded_versions: BTreeSet<i64>,
    tracks_updated: BTreeMap<String, serde_json::Value>,
    committed: bool,
}

struct GplayMockState {
    expected_rsa_public_key_pem: Option<String>,
    issued_tokens: BTreeSet<String>,
    edits: BTreeMap<String, GplayEditState>,
    next_edit_seq: u64,
    next_version_code: i64,
}

/// Start a stateful local HTTP mock server implementing Google OAuth2 `/token` (with real RS256
/// signature verification) and Google Play Developer API v3 (`edits.insert` -> binary
/// `bundles.upload` with SHA-256/MD5 validation -> `tracks.update` -> `edits.commit`).
pub fn start_stateful_gplay_mock(
    expected_rsa_public_key_pem: Option<String>,
    starting_version_code: i64,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut state = GplayMockState {
        expected_rsa_public_key_pem,
        issued_tokens: BTreeSet::new(),
        edits: BTreeMap::new(),
        next_edit_seq: 1,
        next_version_code: starting_version_code,
    };

    RecordingMockServer::start_with_handler(move |rec| {
        // 0. POST /token — OAuth2 JWT bearer exchange
        if rec.method == "POST" && rec.path == "/token" {
            let mut grant_type = None;
            let mut assertion = None;
            for pair in rec.body.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "grant_type" {
                        grant_type = Some(v);
                    } else if k == "assertion" {
                        assertion = Some(v);
                    }
                }
            }
            if grant_type != Some("urn:ietf:params:oauth:grant-type:jwt-bearer") {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "unsupported_grant_type" }),
                );
            }
            let Some(jwt) = assertion else {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "missing_assertion" }),
                );
            };
            if let Some(ref pub_pem) = state.expected_rsa_public_key_pem {
                if verify_rs256_jwt(jwt, pub_pem).is_err() {
                    return MockRouteResponse::status_json(
                        401,
                        json!({ "error": "invalid_grant" }),
                    );
                }
            } else if decode_jwt(jwt).is_err() {
                return MockRouteResponse::status_json(401, json!({ "error": "malformed_jwt" }));
            }
            let token = format!("ya29.stateful-token-{}", state.next_edit_seq);
            state.issued_tokens.insert(token.clone());
            return MockRouteResponse::ok_json(json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 3600
            }));
        }

        // Require Bearer token (if tokens were issued via /token, enforce exact match)
        let auth = rec
            .headers
            .get("authorization")
            .map(String::as_str)
            .unwrap_or("");
        let Some(bearer) = auth.strip_prefix("Bearer ") else {
            return MockRouteResponse::status_json(401, json!({ "error": "missing Bearer token" }));
        };
        if !state.issued_tokens.is_empty() && !state.issued_tokens.contains(bearer) {
            return MockRouteResponse::status_json(401, json!({ "error": "unknown access token" }));
        }

        // 1. POST /androidpublisher/v3/applications/{pkg}/edits
        if rec.method == "POST"
            && rec.path.starts_with("/androidpublisher/v3/applications/")
            && rec.path.ends_with("/edits")
        {
            let pkg = rec
                .path
                .strip_prefix("/androidpublisher/v3/applications/")
                .and_then(|s| s.strip_suffix("/edits"))
                .unwrap_or("")
                .to_string();
            let edit_id = format!("edit-{}", state.next_edit_seq);
            state.next_edit_seq += 1;
            state.edits.insert(
                edit_id.clone(),
                GplayEditState {
                    package_name: pkg,
                    uploaded_versions: BTreeSet::new(),
                    tracks_updated: BTreeMap::new(),
                    committed: false,
                },
            );
            return MockRouteResponse::ok_json(json!({
                "id": edit_id,
                "expiryTimeSeconds": "1700003600"
            }));
        }

        // 2. POST /upload/androidpublisher/v3/applications/{pkg}/edits/{edit_id}/bundles?uploadType=media
        if rec.method == "POST"
            && rec
                .path
                .starts_with("/upload/androidpublisher/v3/applications/")
            && rec.path.contains("/bundles")
        {
            let path_no_q = rec.path.split('?').next().unwrap_or(&rec.path);
            let rest = path_no_q
                .strip_prefix("/upload/androidpublisher/v3/applications/")
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            // [pkg, "edits", edit_id, "bundles"]
            if parts.len() != 4 {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid upload path" }),
                );
            }
            let pkg = parts.first().copied().unwrap_or("");
            let edit_id = parts.get(2).copied().unwrap_or("");
            let Some(edit) = state.edits.get_mut(edit_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "edit not found" }));
            };
            if edit.committed || edit.package_name != pkg {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": "edit closed or package mismatch" }),
                );
            }
            let actual_sha = hex_encode(&sha256(&rec.raw_body));
            let actual_md5_b64 = base64_encode(&md5_digest(&rec.raw_body));
            if let Some(expected_sha) = rec.headers.get("x-upload-content-sha256") {
                if expected_sha != &actual_sha {
                    return MockRouteResponse::status_json(
                        400,
                        json!({ "error": "bundle SHA-256 mismatch" }),
                    );
                }
            }
            if let Some(expected_md5) = rec.headers.get("content-md5") {
                if expected_md5 != &actual_md5_b64 {
                    return MockRouteResponse::status_json(
                        400,
                        json!({ "error": "bundle Content-MD5 mismatch" }),
                    );
                }
            }
            let vc = state.next_version_code;
            state.next_version_code += 1;
            edit.uploaded_versions.insert(vc);
            return MockRouteResponse::ok_json(json!({
                "versionCode": vc,
                "sha256": actual_sha
            }));
        }

        // 3. PUT /androidpublisher/v3/applications/{pkg}/edits/{edit_id}/tracks/{track}
        if rec.method == "PUT"
            && rec.path.starts_with("/androidpublisher/v3/applications/")
            && rec.path.contains("/tracks/")
        {
            let rest = rec
                .path
                .strip_prefix("/androidpublisher/v3/applications/")
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            // [pkg, "edits", edit_id, "tracks", track]
            if parts.len() != 5 {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid track path" }),
                );
            }
            let pkg = parts.first().copied().unwrap_or("");
            let edit_id = parts.get(2).copied().unwrap_or("");
            let track = parts.get(4).copied().unwrap_or("");
            let Some(edit) = state.edits.get_mut(edit_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "edit not found" }));
            };
            if edit.committed || edit.package_name != pkg {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": "edit closed or package mismatch" }),
                );
            }
            let Some(body) = rec.json_body.as_ref() else {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "missing JSON body" }),
                );
            };
            if let Some(release) = body.pointer("/releases/0") {
                if release.get("status").and_then(serde_json::Value::as_str) == Some("inProgress") {
                    let frac = release
                        .get("userFraction")
                        .and_then(serde_json::Value::as_f64);
                    if !matches!(frac, Some(f) if f > 0.0 && f < 1.0) {
                        return MockRouteResponse::status_json(
                            400,
                            json!({ "error": "inProgress rollout requires 0 < userFraction < 1" }),
                        );
                    }
                }
                if let Some(vcs) = release
                    .get("versionCodes")
                    .and_then(serde_json::Value::as_array)
                {
                    for vc_val in vcs {
                        if let Some(vc) = vc_val.as_str().and_then(|s| s.parse::<i64>().ok()) {
                            if !edit.uploaded_versions.contains(&vc) {
                                return MockRouteResponse::status_json(
                                    400,
                                    json!({ "error": format!("versionCode {vc} was not uploaded in edit {edit_id}") }),
                                );
                            }
                        }
                    }
                }
            }
            edit.tracks_updated.insert(track.to_string(), body.clone());
            return MockRouteResponse::ok_json(body.clone());
        }

        // 4. POST /androidpublisher/v3/applications/{pkg}/edits/{edit_id}:commit
        if rec.method == "POST"
            && rec.path.starts_with("/androidpublisher/v3/applications/")
            && rec.path.ends_with(":commit")
        {
            let rest = rec
                .path
                .strip_prefix("/androidpublisher/v3/applications/")
                .and_then(|s| s.strip_suffix(":commit"))
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 3 {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid commit path" }),
                );
            }
            let pkg = parts.first().copied().unwrap_or("");
            let edit_id = parts.get(2).copied().unwrap_or("");
            let Some(edit) = state.edits.get_mut(edit_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "edit not found" }));
            };
            if edit.committed || edit.package_name != pkg {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": "edit already committed or package mismatch" }),
                );
            }
            edit.committed = true;
            return MockRouteResponse::ok_json(json!({ "id": edit_id }));
        }

        MockRouteResponse::status_json(
            404,
            json!({ "error": format!("unhandled route {} {}", rec.method, rec.path) }),
        )
    })
}

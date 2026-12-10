use crate::crypto::{
    base64_encode, base64url_decode, base64url_encode, es256_sign_p8_pem, es256_verify_pem,
    hex_encode, hmac_sha256, md5_digest, rs256_sign_pem, rs256_verify_pem, sha256,
};
use crate::error::FastlaneError;
use crate::http::{
    send_http_request, send_http_request_binary, send_http_request_binary_with_retry,
    send_http_request_with_retry, split_http_url, HttpRequest, HttpResponse, MockRouteResponse,
    RecordingMockServer, RetryPolicy,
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
    pub retry_policy: RetryPolicy,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FullTestFlightReleaseParams {
    pub bundle_id: String,
    pub build_version: String,
    #[serde(default)]
    pub external_groups: Vec<String>,
    #[serde(default)]
    pub localized_whats_new: BTreeMap<String, String>,
    #[serde(default)]
    pub distribute_external: bool,
    #[serde(default)]
    pub expire_previous_builds: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FullTestFlightReleaseResult {
    pub app_id: String,
    pub build_id: String,
    pub assigned_group_ids: Vec<String>,
    pub synced_locales: Vec<String>,
    pub expired_build_ids: Vec<String>,
    pub submitted_for_external_review: bool,
    pub pages_fetched: usize,
    pub total_retries: usize,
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
            retry_policy: RetryPolicy::default(),
        }
    }

    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    fn send_with_retry(&self, req: &HttpRequest) -> Result<(HttpResponse, usize), FastlaneError> {
        let outcome = send_http_request_with_retry(&self.base_url, req, &self.retry_policy)?;
        Ok((outcome.response, outcome.retries))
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

    pub fn list_beta_groups_request(&self, app_id: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            path: format!("/v1/apps/{app_id}/betaGroups?limit=50"),
            headers: self.default_headers(),
            body: String::new(),
        }
    }

    pub fn list_app_builds_request(&self, app_id: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            path: format!("/v1/apps/{app_id}/builds?limit=50"),
            headers: self.default_headers(),
            body: String::new(),
        }
    }

    pub fn list_beta_build_localizations_request(&self, build_id: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            path: format!("/v1/builds/{build_id}/betaBuildLocalizations"),
            headers: self.default_headers(),
            body: String::new(),
        }
    }

    pub fn create_beta_localization_request(
        &self,
        build_id: &str,
        locale: &str,
        whats_new: &str,
    ) -> HttpRequest {
        let payload = json!({
            "data": {
                "attributes": {
                    "locale": locale,
                    "whatsNew": whats_new
                },
                "relationships": {
                    "build": {
                        "data": {
                            "id": build_id,
                            "type": "builds"
                        }
                    }
                },
                "type": "betaBuildLocalizations"
            }
        });
        HttpRequest {
            method: "POST".to_string(),
            path: "/v1/betaBuildLocalizations".to_string(),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    pub fn expire_build_request(&self, build_id: &str) -> HttpRequest {
        let payload = json!({
            "data": {
                "attributes": {
                    "expired": true
                },
                "id": build_id,
                "type": "builds"
            }
        });
        HttpRequest {
            method: "PATCH".to_string(),
            path: format!("/v1/builds/{build_id}"),
            headers: self.default_headers(),
            body: payload.to_string(),
        }
    }

    /// Follow App Store Connect `links.next` cursor pagination across all pages (with 429/503 retries).
    pub fn fetch_paginated_collection(
        &self,
        initial_path: &str,
    ) -> Result<(Vec<serde_json::Value>, Vec<HttpResponse>, usize, usize), FastlaneError> {
        let mut items = Vec::new();
        let mut responses = Vec::new();
        let mut pages_fetched = 0usize;
        let mut total_retries = 0usize;
        let mut next_path: Option<String> = Some(initial_path.to_string());
        let mut seen_paths = BTreeSet::new();

        while let Some(path) = next_path.take() {
            if pages_fetched >= 100 || !seen_paths.insert(path.clone()) {
                break;
            }
            let req = HttpRequest {
                method: "GET".to_string(),
                path,
                headers: self.default_headers(),
                body: String::new(),
            };
            let (resp, retries) = self.send_with_retry(&req)?;
            total_retries += retries;
            ensure_http_2xx("fetch_paginated_collection", &resp)?;
            let parsed: serde_json::Value = serde_json::from_str(&resp.body)?;
            if let Some(arr) = parsed.get("data").and_then(serde_json::Value::as_array) {
                items.extend(arr.iter().cloned());
            }
            if let Some(next_url) = parsed
                .pointer("/links/next")
                .and_then(serde_json::Value::as_str)
            {
                if !next_url.is_empty() {
                    let resolved_path = if next_url.starts_with("http://") {
                        split_http_url(next_url)?.1
                    } else {
                        next_url.to_string()
                    };
                    next_path = Some(resolved_path);
                }
            }
            responses.push(resp);
            pages_fetched += 1;
        }

        Ok((items, responses, pages_fetched, total_retries))
    }

    /// Execute a full production TestFlight (`pilot`) release flow:
    /// 1. Lookup app & build (with 429/503 retries)
    /// 2. Sync multi-locale `whatsNew` (PATCH existing locales, POST missing locales)
    /// 3. Resolve External Beta Groups via paginated `links.next` and assign build to each group
    /// 4. Submit for External Beta App Review if `distribute_external` is true
    /// 5. Expire all older non-expired builds via paginated `links.next` if `expire_previous_builds` is true
    pub fn run_full_testflight_release(
        &self,
        params: &FullTestFlightReleaseParams,
    ) -> Result<FullTestFlightReleaseResult, FastlaneError> {
        let mut responses = Vec::new();
        let mut total_retries = 0usize;
        let mut pages_fetched = 0usize;

        // 1. Lookup app
        let (app_resp, r) = self.send_with_retry(&self.lookup_app_request(&params.bundle_id))?;
        total_retries += r;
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

        // 2. Lookup target build
        let (build_resp, r) =
            self.send_with_retry(&self.list_builds_request(&app_id, &params.build_version))?;
        total_retries += r;
        ensure_http_2xx("list_builds", &build_resp)?;
        let build_json: serde_json::Value = serde_json::from_str(&build_resp.body)?;
        let build_id = build_json
            .pointer("/data/0/id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| FastlaneError::ApiError {
                message: "list_builds response missing /data/0/id".to_string(),
            })?
            .to_string();
        responses.push(build_resp);

        // 3. Multi-locale whats_new sync (GET existing -> PATCH existing / POST new)
        let mut synced_locales = Vec::new();
        if !params.localized_whats_new.is_empty() {
            let (locs_resp, r) =
                self.send_with_retry(&self.list_beta_build_localizations_request(&build_id))?;
            total_retries += r;
            ensure_http_2xx("list_beta_build_localizations", &locs_resp)?;
            let locs_json: serde_json::Value = serde_json::from_str(&locs_resp.body)?;
            responses.push(locs_resp);

            let mut existing_by_locale: BTreeMap<String, String> = BTreeMap::new();
            if let Some(arr) = locs_json.get("data").and_then(serde_json::Value::as_array) {
                for item in arr {
                    if let (Some(id), Some(loc)) = (
                        item.get("id").and_then(serde_json::Value::as_str),
                        item.pointer("/attributes/locale")
                            .and_then(serde_json::Value::as_str),
                    ) {
                        existing_by_locale.insert(loc.to_string(), id.to_string());
                    }
                }
            }

            for (locale, notes) in &params.localized_whats_new {
                let req = if let Some(existing_id) = existing_by_locale.get(locale) {
                    self.update_beta_localization_request(existing_id, notes)
                } else {
                    self.create_beta_localization_request(&build_id, locale, notes)
                };
                let (sync_resp, r) = self.send_with_retry(&req)?;
                total_retries += r;
                ensure_http_2xx("sync_beta_localization", &sync_resp)?;
                responses.push(sync_resp);
                synced_locales.push(locale.clone());
            }
        }

        // 4. External Beta Groups resolution (paginated) & assignment
        let mut assigned_group_ids = Vec::new();
        if !params.external_groups.is_empty() {
            let (group_items, group_resps, pages, r) =
                self.fetch_paginated_collection(&format!("/v1/apps/{app_id}/betaGroups?limit=50"))?;
            pages_fetched += pages;
            total_retries += r;
            responses.extend(group_resps);

            let mut name_to_id: BTreeMap<String, String> = BTreeMap::new();
            let mut known_ids: BTreeSet<String> = BTreeSet::new();
            for g in &group_items {
                if let Some(id) = g.get("id").and_then(serde_json::Value::as_str) {
                    known_ids.insert(id.to_string());
                    if let Some(name) = g
                        .pointer("/attributes/name")
                        .and_then(serde_json::Value::as_str)
                    {
                        name_to_id.insert(name.to_string(), id.to_string());
                    }
                }
            }

            for target in &params.external_groups {
                let resolved_id = if known_ids.contains(target) {
                    target.clone()
                } else if let Some(id) = name_to_id.get(target) {
                    id.clone()
                } else {
                    return Err(FastlaneError::ApiError {
                        message: format!("TestFlight beta group not found: '{target}'"),
                    });
                };
                let (add_resp, r) = self.send_with_retry(
                    &self.add_build_to_beta_group_request(&resolved_id, &build_id),
                )?;
                total_retries += r;
                ensure_http_2xx("add_build_to_beta_group", &add_resp)?;
                responses.push(add_resp);
                assigned_group_ids.push(resolved_id);
            }
        }

        // 5. Distribute external -> submit for Beta App Review
        let mut submitted_for_external_review = false;
        if params.distribute_external {
            let (sub_resp, r) =
                self.send_with_retry(&self.submit_for_beta_review_request(&build_id))?;
            total_retries += r;
            ensure_http_2xx("submit_for_beta_review", &sub_resp)?;
            responses.push(sub_resp);
            submitted_for_external_review = true;
        }

        // 6. Expire previous builds (paginated)
        let mut expired_build_ids = Vec::new();
        if params.expire_previous_builds {
            let (build_items, build_resps, pages, r) =
                self.fetch_paginated_collection(&format!("/v1/apps/{app_id}/builds?limit=50"))?;
            pages_fetched += pages;
            total_retries += r;
            responses.extend(build_resps);

            for item in &build_items {
                let Some(old_id) = item.get("id").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let already_expired = item
                    .pointer("/attributes/expired")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if old_id == build_id || already_expired {
                    continue;
                }
                let (exp_resp, r) = self.send_with_retry(&self.expire_build_request(old_id))?;
                total_retries += r;
                ensure_http_2xx("expire_previous_build", &exp_resp)?;
                responses.push(exp_resp);
                expired_build_ids.push(old_id.to_string());
            }
        }

        Ok(FullTestFlightReleaseResult {
            app_id,
            build_id,
            assigned_group_ids,
            synced_locales,
            expired_build_ids,
            submitted_for_external_review,
            pages_fetched,
            total_retries,
            responses,
        })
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_app_update_priority: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayPromoteTrackParams {
    pub package_name: String,
    pub from_track: String,
    pub to_track: String,
    pub release_name: String,
    pub status: String,
    #[serde(default)]
    pub version_codes: Vec<String>,
    pub rollout_fraction: Option<String>,
    #[serde(default)]
    pub in_app_update_priority: Option<u8>,
    #[serde(default)]
    pub release_notes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayPromoteTrackResult {
    pub edit_id: String,
    pub from_track: String,
    pub to_track: String,
    pub promoted_version_codes: Vec<String>,
    pub final_status: String,
    pub committed: bool,
    pub conflict_retries: usize,
    pub http_retries: usize,
    pub responses: Vec<HttpResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayStagedRolloutUpdateParams {
    pub package_name: String,
    pub track: String,
    pub new_user_fraction: String,
    pub release_name: Option<String>,
    #[serde(default)]
    pub in_app_update_priority: Option<u8>,
    #[serde(default)]
    pub release_notes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlayRolloutAction {
    Halt,
    Resume,
    Complete,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayRolloutControlParams {
    pub package_name: String,
    pub track: String,
    #[serde(default)]
    pub release_name: Option<String>,
    /// Optional target `userFraction` when resuming a halted rollout (if omitted, preserves halted fraction).
    #[serde(default)]
    pub resume_user_fraction: Option<String>,
    #[serde(default)]
    pub release_notes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayRolloutControlResult {
    pub edit_id: String,
    pub track: String,
    pub action: PlayRolloutAction,
    pub previous_status: String,
    pub final_status: String,
    pub version_codes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_fraction: Option<String>,
    pub committed: bool,
    pub conflict_retries: usize,
    pub http_retries: usize,
    pub responses: Vec<HttpResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayMoney {
    pub currency: String,
    #[serde(rename = "priceMicros")]
    pub price_micros: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayInAppProductListing {
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub benefits: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayInAppProduct {
    pub sku: String,
    #[serde(rename = "packageName")]
    pub package_name: String,
    #[serde(rename = "purchaseType")]
    pub purchase_type: String,
    pub status: String,
    #[serde(rename = "defaultLanguage")]
    pub default_language: String,
    #[serde(rename = "defaultPrice")]
    pub default_price: PlayMoney,
    #[serde(default)]
    pub prices: BTreeMap<String, PlayMoney>,
    #[serde(default)]
    pub listings: BTreeMap<String, PlayInAppProductListing>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayInAppProductIssue {
    pub sku: String,
    pub field: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayInAppProductValidationReport {
    pub valid: bool,
    pub product_count: usize,
    pub errors: Vec<PlayInAppProductIssue>,
    pub warnings: Vec<PlayInAppProductIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayInAppProductsSyncResult {
    pub package_name: String,
    pub created_skus: Vec<String>,
    pub updated_skus: Vec<String>,
    pub unchanged_skus: Vec<String>,
    pub total_synced: usize,
    pub http_retries: usize,
    pub responses: Vec<HttpResponse>,
}

pub const PLAY_IAP_MAX_SKU_LEN: usize = 40;
pub const PLAY_IAP_MAX_TITLE_CHARS: usize = 55;
pub const PLAY_IAP_MAX_DESCRIPTION_CHARS: usize = 80;

/// Offline validation for a batch of Google Play `inappproducts` definitions before syncing.
pub fn validate_play_inapp_products(
    products: &[PlayInAppProduct],
) -> PlayInAppProductValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_skus = BTreeSet::new();

    for p in products {
        // 1. SKU syntax & uniqueness
        if p.sku.is_empty() || p.sku.len() > PLAY_IAP_MAX_SKU_LEN || !is_valid_play_sku(&p.sku) {
            errors.push(PlayInAppProductIssue {
                sku: p.sku.clone(),
                field: "sku".to_string(),
                code: "iap_invalid_sku".to_string(),
                message: format!(
                    "SKU '{}' must start with [a-z0-9], use only [a-z0-9_.], and be <= {} chars",
                    p.sku, PLAY_IAP_MAX_SKU_LEN
                ),
            });
        } else if !seen_skus.insert(p.sku.clone()) {
            errors.push(PlayInAppProductIssue {
                sku: p.sku.clone(),
                field: "sku".to_string(),
                code: "iap_duplicate_sku".to_string(),
                message: format!("duplicate SKU '{}' in batch", p.sku),
            });
        }

        // 2. purchaseType & status
        if p.purchase_type != "managedUser" && p.purchase_type != "subscription" {
            errors.push(PlayInAppProductIssue {
                sku: p.sku.clone(),
                field: "purchaseType".to_string(),
                code: "iap_invalid_purchase_type".to_string(),
                message: format!(
                    "SKU '{}' has unsupported purchaseType '{}' (expected 'managedUser' or 'subscription')",
                    p.sku, p.purchase_type
                ),
            });
        }
        if p.status != "active" && p.status != "inactive" {
            errors.push(PlayInAppProductIssue {
                sku: p.sku.clone(),
                field: "status".to_string(),
                code: "iap_invalid_status".to_string(),
                message: format!(
                    "SKU '{}' has unsupported status '{}' (expected 'active' or 'inactive')",
                    p.sku, p.status
                ),
            });
        }

        // 3. Default price & per-region prices
        validate_play_money(&p.sku, "defaultPrice", &p.default_price, &mut errors);
        for (region, money) in &p.prices {
            if region.len() != 2 || !region.bytes().all(|b| b.is_ascii_uppercase()) {
                errors.push(PlayInAppProductIssue {
                    sku: p.sku.clone(),
                    field: format!("prices.{region}"),
                    code: "iap_invalid_region_code".to_string(),
                    message: format!(
                        "SKU '{}' has invalid ISO-3166 region code '{region}' (expected 2 uppercase letters)",
                        p.sku
                    ),
                });
            }
            validate_play_money(&p.sku, &format!("prices.{region}"), money, &mut errors);
        }

        // 4. Listings & defaultLanguage
        if p.default_language.trim().is_empty() {
            errors.push(PlayInAppProductIssue {
                sku: p.sku.clone(),
                field: "defaultLanguage".to_string(),
                code: "iap_missing_default_language".to_string(),
                message: format!("SKU '{}' is missing defaultLanguage", p.sku),
            });
        } else if !p.listings.contains_key(&p.default_language) {
            errors.push(PlayInAppProductIssue {
                sku: p.sku.clone(),
                field: "listings".to_string(),
                code: "iap_missing_default_listing".to_string(),
                message: format!(
                    "SKU '{}' listings missing entry for defaultLanguage '{}'",
                    p.sku, p.default_language
                ),
            });
        }

        for (locale, listing) in &p.listings {
            let title_len = listing.title.chars().count();
            if title_len == 0 || title_len > PLAY_IAP_MAX_TITLE_CHARS {
                errors.push(PlayInAppProductIssue {
                    sku: p.sku.clone(),
                    field: format!("listings.{locale}.title"),
                    code: "iap_title_limit_violation".to_string(),
                    message: format!(
                        "SKU '{}' [{locale}] title length {} must be in 1..={}",
                        p.sku, title_len, PLAY_IAP_MAX_TITLE_CHARS
                    ),
                });
            }
            let desc_len = listing.description.chars().count();
            if desc_len == 0 || desc_len > PLAY_IAP_MAX_DESCRIPTION_CHARS {
                errors.push(PlayInAppProductIssue {
                    sku: p.sku.clone(),
                    field: format!("listings.{locale}.description"),
                    code: "iap_description_limit_violation".to_string(),
                    message: format!(
                        "SKU '{}' [{locale}] description length {} must be in 1..={}",
                        p.sku, desc_len, PLAY_IAP_MAX_DESCRIPTION_CHARS
                    ),
                });
            }
        }

        if p.prices.is_empty() {
            warnings.push(PlayInAppProductIssue {
                sku: p.sku.clone(),
                field: "prices".to_string(),
                code: "iap_no_region_prices".to_string(),
                message: format!(
                    "SKU '{}' has no regional price overrides; Google Play will auto-convert defaultPrice",
                    p.sku
                ),
            });
        }
    }

    PlayInAppProductValidationReport {
        valid: errors.is_empty(),
        product_count: products.len(),
        errors,
        warnings,
    }
}

fn is_valid_play_sku(sku: &str) -> bool {
    let mut bytes = sku.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
}

fn validate_play_money(
    sku: &str,
    field: &str,
    money: &PlayMoney,
    errors: &mut Vec<PlayInAppProductIssue>,
) {
    if money.currency.len() != 3 || !money.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        errors.push(PlayInAppProductIssue {
            sku: sku.to_string(),
            field: format!("{field}.currency"),
            code: "iap_invalid_currency".to_string(),
            message: format!(
                "SKU '{sku}' {field} currency '{}' must be a 3-letter uppercase ISO-4217 code",
                money.currency
            ),
        });
    }
    match money.price_micros.parse::<u64>() {
        Ok(v) if v > 0 => {}
        _ => {
            errors.push(PlayInAppProductIssue {
                sku: sku.to_string(),
                field: format!("{field}.priceMicros"),
                code: "iap_invalid_price_micros".to_string(),
                message: format!(
                    "SKU '{sku}' {field} priceMicros '{}' must be a positive integer",
                    money.price_micros
                ),
            });
        }
    }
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DeobfuscationFileType {
    Proguard,
    NativeCode,
}

impl DeobfuscationFileType {
    pub fn as_api_str(self) -> &'static str {
        match self {
            Self::Proguard => "proguard",
            Self::NativeCode => "nativeCode",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayDeobfuscationUploadParams {
    pub package_name: String,
    pub edit_id: String,
    pub apk_version_code: i64,
    pub file_type: DeobfuscationFileType,
    pub mapping_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayDeobfuscationUploadResult {
    pub edit_id: String,
    pub apk_version_code: i64,
    pub symbol_type: String,
    pub sha256: String,
    pub retries: usize,
    pub response: HttpResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayBinaryReleaseWithMappingParams {
    pub package_name: String,
    pub track: String,
    pub aab_bytes: Vec<u8>,
    pub release: PlayTrackRelease,
    pub proguard_mapping_bytes: Option<Vec<u8>>,
    pub native_symbols_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayBinaryReleaseWithMappingResult {
    pub edit_id: String,
    pub uploaded_version_code: i64,
    pub uploaded_sha256: String,
    pub uploaded_deobfuscation_types: Vec<String>,
    pub deobfuscation_sha256: BTreeMap<String, String>,
    pub committed: bool,
    pub http_retries: usize,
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
    pub retry_policy: RetryPolicy,
}

impl GooglePlayClient {
    pub fn new(base_url: impl Into<String>, access_token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            access_token: access_token.into(),
            retry_policy: RetryPolicy::default(),
        }
    }

    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    fn send_with_retry(&self, req: &HttpRequest) -> Result<(HttpResponse, usize), FastlaneError> {
        let outcome = send_http_request_with_retry(&self.base_url, req, &self.retry_policy)?;
        Ok((outcome.response, outcome.retries))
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
        if let Some(prio) = release.in_app_update_priority {
            release_obj.insert("inAppUpdatePriority".to_string(), json!(prio));
        }
        release_obj.insert("name".to_string(), json!(release.name));
        if !notes.is_empty() {
            release_obj.insert("releaseNotes".to_string(), json!(notes));
        }
        release_obj.insert("status".to_string(), json!(release.status));
        if release.status != "completed" {
            if let Some(ref frac) = release.rollout_fraction {
                if let Ok(parsed) = frac.parse::<f64>() {
                    if parsed > 0.0 && parsed < 1.0 {
                        release_obj.insert("userFraction".to_string(), json!(parsed));
                    }
                }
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

    pub fn get_track_request(&self, package_name: &str, edit_id: &str, track: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            path: format!(
                "/androidpublisher/v3/applications/{package_name}/edits/{edit_id}/tracks/{track}"
            ),
            headers: self.default_headers(),
            body: String::new(),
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
        let upload_outcome = send_http_request_binary_with_retry(
            &self.base_url,
            "POST",
            &upload_path,
            &upload_headers,
            &params.aab_bytes,
            &self.retry_policy,
        )?;
        let upload_resp = upload_outcome.response;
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
        if let Some(prio) = release.in_app_update_priority {
            if prio > 5 {
                return Err(FastlaneError::ApiError {
                    message: format!("inAppUpdatePriority must be in 0..=5, got {prio}"),
                });
            }
        }
        if release.version_codes.is_empty() {
            release
                .version_codes
                .push(uploaded_version_code.to_string());
        }
        let (track_resp, _) = self.send_with_retry(&self.update_track_request(
            &params.package_name,
            &edit_id,
            &params.track,
            &release,
        ))?;
        ensure_http_2xx("tracks.update", &track_resp)?;
        responses.push(track_resp);

        // 4. edits.commit
        let (commit_resp, _) =
            self.send_with_retry(&self.commit_edit_request(&params.package_name, &edit_id))?;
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

    /// Upload a ProGuard/R8 `mapping.txt` (`proguard`) or native debug symbols ZIP (`nativeCode`)
    /// to Google Play Developer API v3 `edits.deobfuscationfiles.upload` with SHA-256 & MD5 headers
    /// and automatic `429`/`503` retry backoff.
    pub fn upload_deobfuscation_file(
        &self,
        params: &PlayDeobfuscationUploadParams,
    ) -> Result<PlayDeobfuscationUploadResult, FastlaneError> {
        if params.mapping_bytes.is_empty() {
            return Err(FastlaneError::ApiError {
                message: "deobfuscation mapping file cannot be empty".to_string(),
            });
        }
        let file_sha256 = hex_encode(&sha256(&params.mapping_bytes));
        let file_md5_b64 = base64_encode(&md5_digest(&params.mapping_bytes));
        let mut headers = self.default_headers();
        headers.insert(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        );
        headers.insert("X-Upload-Content-SHA256".to_string(), file_sha256.clone());
        headers.insert("Content-MD5".to_string(), file_md5_b64);

        let path = format!(
            "/upload/androidpublisher/v3/applications/{}/edits/{}/apks/{}/deobfuscationfiles/{}?uploadType=media",
            params.package_name,
            params.edit_id,
            params.apk_version_code,
            params.file_type.as_api_str()
        );
        let outcome = send_http_request_binary_with_retry(
            &self.base_url,
            "POST",
            &path,
            &headers,
            &params.mapping_bytes,
            &self.retry_policy,
        )?;
        let resp = outcome.response;
        ensure_http_2xx("deobfuscationfiles.upload", &resp)?;
        let body_json: serde_json::Value = serde_json::from_str(&resp.body)?;
        let symbol_type = body_json
            .pointer("/deobfuscationFile/symbolType")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(params.file_type.as_api_str())
            .to_string();

        Ok(PlayDeobfuscationUploadResult {
            edit_id: params.edit_id.clone(),
            apk_version_code: params.apk_version_code,
            symbol_type,
            sha256: file_sha256,
            retries: outcome.retries,
            response: resp,
        })
    }

    /// Execute binary AAB upload + optional ProGuard/R8 `mapping.txt` & native debug symbols upload
    /// + track assignment + commit in a single atomic Google Play edit.
    pub fn run_binary_play_release_with_mapping(
        &self,
        params: &PlayBinaryReleaseWithMappingParams,
    ) -> Result<PlayBinaryReleaseWithMappingResult, FastlaneError> {
        let mut responses = Vec::new();
        let mut http_retries = 0usize;
        let bundle_sha256 = hex_encode(&sha256(&params.aab_bytes));
        let bundle_md5_b64 = base64_encode(&md5_digest(&params.aab_bytes));

        // 1. edits.insert
        let (edit_resp, r) =
            self.send_with_retry(&self.create_edit_request(&params.package_name))?;
        http_retries += r;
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

        // 2. bundles.upload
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
        let upload_outcome = send_http_request_binary_with_retry(
            &self.base_url,
            "POST",
            &upload_path,
            &upload_headers,
            &params.aab_bytes,
            &self.retry_policy,
        )?;
        http_retries += upload_outcome.retries;
        let upload_resp = upload_outcome.response;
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

        // 2b. Optional deobfuscationfiles.upload (proguard & nativeCode)
        let mut uploaded_deobfuscation_types = Vec::new();
        let mut deobfuscation_sha256 = BTreeMap::new();
        if let Some(ref mapping) = params.proguard_mapping_bytes {
            let res = self.upload_deobfuscation_file(&PlayDeobfuscationUploadParams {
                package_name: params.package_name.clone(),
                edit_id: edit_id.clone(),
                apk_version_code: uploaded_version_code,
                file_type: DeobfuscationFileType::Proguard,
                mapping_bytes: mapping.clone(),
            })?;
            http_retries += res.retries;
            uploaded_deobfuscation_types.push(res.symbol_type.clone());
            deobfuscation_sha256.insert(res.symbol_type, res.sha256);
            responses.push(res.response);
        }
        if let Some(ref native_syms) = params.native_symbols_bytes {
            let res = self.upload_deobfuscation_file(&PlayDeobfuscationUploadParams {
                package_name: params.package_name.clone(),
                edit_id: edit_id.clone(),
                apk_version_code: uploaded_version_code,
                file_type: DeobfuscationFileType::NativeCode,
                mapping_bytes: native_syms.clone(),
            })?;
            http_retries += res.retries;
            uploaded_deobfuscation_types.push(res.symbol_type.clone());
            deobfuscation_sha256.insert(res.symbol_type, res.sha256);
            responses.push(res.response);
        }

        // 3. tracks.update
        let mut release = params.release.clone();
        if release.version_codes.is_empty() {
            release
                .version_codes
                .push(uploaded_version_code.to_string());
        }
        let (track_resp, r) = self.send_with_retry(&self.update_track_request(
            &params.package_name,
            &edit_id,
            &params.track,
            &release,
        ))?;
        http_retries += r;
        ensure_http_2xx("tracks.update", &track_resp)?;
        responses.push(track_resp);

        // 4. edits.commit
        let (commit_resp, r) =
            self.send_with_retry(&self.commit_edit_request(&params.package_name, &edit_id))?;
        http_retries += r;
        ensure_http_2xx("edits.commit", &commit_resp)?;
        responses.push(commit_resp);

        Ok(PlayBinaryReleaseWithMappingResult {
            edit_id,
            uploaded_version_code,
            uploaded_sha256: server_sha,
            uploaded_deobfuscation_types,
            deobfuscation_sha256,
            committed: true,
            http_retries,
            responses,
        })
    }

    /// Promote a release from `from_track` (e.g. `internal`) to `to_track` (e.g. `beta` / `production`)
    /// with full `inAppUpdatePriority` (0..=5), multi-locale release notes, draft/staged/completed status,
    /// `429 Retry-After` backoff, and `409 Conflict` idempotent edit-reopen recovery.
    pub fn promote_track(
        &self,
        params: &PlayPromoteTrackParams,
    ) -> Result<PlayPromoteTrackResult, FastlaneError> {
        if let Some(prio) = params.in_app_update_priority {
            if prio > 5 {
                return Err(FastlaneError::ApiError {
                    message: format!("inAppUpdatePriority must be in 0..=5, got {prio}"),
                });
            }
        }

        let mut responses = Vec::new();
        let mut http_retries = 0usize;
        let mut conflict_retries = 0usize;

        loop {
            // 1. Open fresh edit
            let (edit_resp, r) =
                self.send_with_retry(&self.create_edit_request(&params.package_name))?;
            http_retries += r;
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

            // 2. Fetch source track versionCodes if not explicitly overridden
            let mut version_codes = params.version_codes.clone();
            if version_codes.is_empty() {
                let (get_resp, r) = self.send_with_retry(&self.get_track_request(
                    &params.package_name,
                    &edit_id,
                    &params.from_track,
                ))?;
                http_retries += r;
                ensure_http_2xx("tracks.get", &get_resp)?;
                let track_json: serde_json::Value = serde_json::from_str(&get_resp.body)?;
                if let Some(vcs) = track_json
                    .pointer("/releases/0/versionCodes")
                    .and_then(serde_json::Value::as_array)
                {
                    for vc in vcs {
                        if let Some(s) = vc.as_str() {
                            version_codes.push(s.to_string());
                        } else if let Some(n) = vc.as_i64() {
                            version_codes.push(n.to_string());
                        }
                    }
                }
                responses.push(get_resp);
            }

            if version_codes.is_empty() {
                return Err(FastlaneError::ApiError {
                    message: format!(
                        "source track '{}' has no versionCodes to promote",
                        params.from_track
                    ),
                });
            }

            // Normalize status when rollout_fraction == 1.0
            let (final_status, final_fraction) =
                normalize_rollout_status(&params.status, params.rollout_fraction.as_deref());

            let release = PlayTrackRelease {
                name: params.release_name.clone(),
                status: final_status.clone(),
                version_codes: version_codes.clone(),
                release_notes: params.release_notes.clone(),
                rollout_fraction: final_fraction,
                in_app_update_priority: params.in_app_update_priority,
            };

            // 3. Update target track
            let (track_resp, r) = self.send_with_retry(&self.update_track_request(
                &params.package_name,
                &edit_id,
                &params.to_track,
                &release,
            ))?;
            http_retries += r;
            if track_resp.status_code == 409 && conflict_retries < self.retry_policy.max_retries {
                responses.push(track_resp);
                conflict_retries += 1;
                continue;
            }
            ensure_http_2xx("tracks.update", &track_resp)?;
            responses.push(track_resp);

            // 4. Commit edit (recover idempotently on 409 edit conflict)
            let (commit_resp, r) =
                self.send_with_retry(&self.commit_edit_request(&params.package_name, &edit_id))?;
            http_retries += r;
            if commit_resp.status_code == 409 && conflict_retries < self.retry_policy.max_retries {
                responses.push(commit_resp);
                conflict_retries += 1;
                continue;
            }
            ensure_http_2xx("edits.commit", &commit_resp)?;
            responses.push(commit_resp);

            return Ok(PlayPromoteTrackResult {
                edit_id,
                from_track: params.from_track.clone(),
                to_track: params.to_track.clone(),
                promoted_version_codes: version_codes,
                final_status,
                committed: true,
                conflict_retries,
                http_retries,
                responses,
            });
        }
    }

    /// Update an existing staged rollout on `track` (e.g. `0.1` -> `0.5` -> `1.0` completed).
    pub fn update_staged_rollout(
        &self,
        params: &PlayStagedRolloutUpdateParams,
    ) -> Result<PlayPromoteTrackResult, FastlaneError> {
        let parsed_frac =
            params
                .new_user_fraction
                .parse::<f64>()
                .map_err(|_| FastlaneError::ApiError {
                    message: format!("invalid rollout fraction '{}'", params.new_user_fraction),
                })?;
        if !(parsed_frac > 0.0 && parsed_frac <= 1.0) {
            return Err(FastlaneError::ApiError {
                message: format!("rollout fraction must be in (0.0, 1.0], got {parsed_frac}"),
            });
        }
        let status = if (parsed_frac - 1.0).abs() < f64::EPSILON {
            "completed".to_string()
        } else {
            "inProgress".to_string()
        };
        let rollout_fraction = if status == "completed" {
            None
        } else {
            Some(params.new_user_fraction.clone())
        };
        self.promote_track(&PlayPromoteTrackParams {
            package_name: params.package_name.clone(),
            from_track: params.track.clone(),
            to_track: params.track.clone(),
            release_name: params
                .release_name
                .clone()
                .unwrap_or_else(|| format!("rollout-{}", params.new_user_fraction)),
            status,
            version_codes: Vec::new(),
            rollout_fraction,
            in_app_update_priority: params.in_app_update_priority,
            release_notes: params.release_notes.clone(),
        })
    }

    /// Halt an `inProgress` staged rollout on `track` while preserving its `userFraction` & `versionCodes`.
    pub fn halt_rollout(
        &self,
        params: &PlayRolloutControlParams,
    ) -> Result<PlayRolloutControlResult, FastlaneError> {
        self.control_rollout(PlayRolloutAction::Halt, params)
    }

    /// Resume a `halted` staged rollout on `track` (optionally raising `resume_user_fraction`).
    pub fn resume_rollout(
        &self,
        params: &PlayRolloutControlParams,
    ) -> Result<PlayRolloutControlResult, FastlaneError> {
        self.control_rollout(PlayRolloutAction::Resume, params)
    }

    /// Complete an `inProgress` or `halted` staged rollout to 100% (`status = "completed"`).
    pub fn complete_rollout(
        &self,
        params: &PlayRolloutControlParams,
    ) -> Result<PlayRolloutControlResult, FastlaneError> {
        self.control_rollout(PlayRolloutAction::Complete, params)
    }

    /// Execute a staged rollout lifecycle transition (`halt`, `resume`, or `complete`)
    /// with strict state-transition validation, `429 Retry-After` backoff, and `409` edit-conflict recovery.
    pub fn control_rollout(
        &self,
        action: PlayRolloutAction,
        params: &PlayRolloutControlParams,
    ) -> Result<PlayRolloutControlResult, FastlaneError> {
        let mut responses = Vec::new();
        let mut http_retries = 0usize;
        let mut conflict_retries = 0usize;

        loop {
            // 1. Open fresh edit
            let (edit_resp, r) =
                self.send_with_retry(&self.create_edit_request(&params.package_name))?;
            http_retries += r;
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

            // 2. Inspect current release on track
            let (get_resp, r) = self.send_with_retry(&self.get_track_request(
                &params.package_name,
                &edit_id,
                &params.track,
            ))?;
            http_retries += r;
            ensure_http_2xx("tracks.get", &get_resp)?;
            let track_json: serde_json::Value = serde_json::from_str(&get_resp.body)?;
            responses.push(get_resp);

            let current_release =
                track_json
                    .pointer("/releases/0")
                    .ok_or_else(|| FastlaneError::ApiError {
                        message: format!("track '{}' has no active release", params.track),
                    })?;

            let previous_status = current_release
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let existing_name = current_release
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("release")
                .to_string();
            let existing_frac = current_release
                .get("userFraction")
                .and_then(serde_json::Value::as_f64);
            let existing_prio = current_release
                .get("inAppUpdatePriority")
                .and_then(serde_json::Value::as_u64)
                .map(|p| p as u8);

            let mut version_codes = Vec::new();
            if let Some(vcs) = current_release
                .get("versionCodes")
                .and_then(serde_json::Value::as_array)
            {
                for vc in vcs {
                    if let Some(s) = vc.as_str() {
                        version_codes.push(s.to_string());
                    } else if let Some(n) = vc.as_i64() {
                        version_codes.push(n.to_string());
                    }
                }
            }
            if version_codes.is_empty() {
                return Err(FastlaneError::ApiError {
                    message: format!("track '{}' release has no versionCodes", params.track),
                });
            }

            let (final_status, final_fraction): (String, Option<String>) = match action {
                PlayRolloutAction::Halt => {
                    if previous_status != "inProgress" {
                        return Err(FastlaneError::ApiError {
                            message: format!(
                                "cannot halt track '{}' release with status '{}' (must be 'inProgress')",
                                params.track, previous_status
                            ),
                        });
                    }
                    let frac = existing_frac.ok_or_else(|| FastlaneError::ApiError {
                        message: format!(
                            "inProgress release on track '{}' is missing userFraction",
                            params.track
                        ),
                    })?;
                    ("halted".to_string(), Some(format_fraction_compact(frac)))
                }
                PlayRolloutAction::Resume => {
                    if previous_status != "halted" {
                        return Err(FastlaneError::ApiError {
                            message: format!(
                                "cannot resume track '{}' release with status '{}' (must be 'halted')",
                                params.track, previous_status
                            ),
                        });
                    }
                    let target_frac_str = match &params.resume_user_fraction {
                        Some(raw) => {
                            let parsed =
                                raw.parse::<f64>().map_err(|_| FastlaneError::ApiError {
                                    message: format!("invalid resume_user_fraction '{raw}'"),
                                })?;
                            if !(parsed > 0.0 && parsed < 1.0) {
                                return Err(FastlaneError::ApiError {
                                    message: format!(
                                        "resume_user_fraction must be in (0.0, 1.0), got {parsed}; use complete_rollout for 100%"
                                    ),
                                });
                            }
                            if let Some(prev_f) = existing_frac {
                                if parsed + f64::EPSILON < prev_f {
                                    return Err(FastlaneError::ApiError {
                                        message: format!(
                                            "resume_user_fraction {parsed} cannot be lower than halted fraction {prev_f}"
                                        ),
                                    });
                                }
                            }
                            raw.clone()
                        }
                        None => {
                            let prev_f = existing_frac.ok_or_else(|| FastlaneError::ApiError {
                                message: format!(
                                    "halted release on track '{}' is missing userFraction and no resume_user_fraction provided",
                                    params.track
                                ),
                            })?;
                            format_fraction_compact(prev_f)
                        }
                    };
                    ("inProgress".to_string(), Some(target_frac_str))
                }
                PlayRolloutAction::Complete => {
                    if previous_status != "inProgress" && previous_status != "halted" {
                        return Err(FastlaneError::ApiError {
                            message: format!(
                                "cannot complete track '{}' release with status '{}' (must be 'inProgress' or 'halted')",
                                params.track, previous_status
                            ),
                        });
                    }
                    ("completed".to_string(), None)
                }
            };

            let release = PlayTrackRelease {
                name: params.release_name.clone().unwrap_or(existing_name),
                status: final_status.clone(),
                version_codes: version_codes.clone(),
                release_notes: params.release_notes.clone(),
                rollout_fraction: final_fraction.clone(),
                in_app_update_priority: existing_prio,
            };

            // 3. Update track
            let (track_resp, r) = self.send_with_retry(&self.update_track_request(
                &params.package_name,
                &edit_id,
                &params.track,
                &release,
            ))?;
            http_retries += r;
            if track_resp.status_code == 409 && conflict_retries < self.retry_policy.max_retries {
                responses.push(track_resp);
                conflict_retries += 1;
                continue;
            }
            ensure_http_2xx("tracks.update", &track_resp)?;
            responses.push(track_resp);

            // 4. Commit edit
            let (commit_resp, r) =
                self.send_with_retry(&self.commit_edit_request(&params.package_name, &edit_id))?;
            http_retries += r;
            if commit_resp.status_code == 409 && conflict_retries < self.retry_policy.max_retries {
                responses.push(commit_resp);
                conflict_retries += 1;
                continue;
            }
            ensure_http_2xx("edits.commit", &commit_resp)?;
            responses.push(commit_resp);

            return Ok(PlayRolloutControlResult {
                edit_id,
                track: params.track.clone(),
                action,
                previous_status,
                final_status,
                version_codes,
                user_fraction: final_fraction,
                committed: true,
                conflict_retries,
                http_retries,
                responses,
            });
        }
    }

    pub fn list_inapp_products_request(&self, package_name: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            path: format!("/androidpublisher/v3/applications/{package_name}/inappproducts"),
            headers: self.default_headers(),
            body: String::new(),
        }
    }

    pub fn create_inapp_product_request(
        &self,
        package_name: &str,
        product: &PlayInAppProduct,
    ) -> Result<HttpRequest, FastlaneError> {
        let body = serde_json::to_string(product)?;
        Ok(HttpRequest {
            method: "POST".to_string(),
            path: format!("/androidpublisher/v3/applications/{package_name}/inappproducts"),
            headers: self.default_headers(),
            body,
        })
    }

    pub fn update_inapp_product_request(
        &self,
        package_name: &str,
        product: &PlayInAppProduct,
    ) -> Result<HttpRequest, FastlaneError> {
        let body = serde_json::to_string(product)?;
        Ok(HttpRequest {
            method: "PUT".to_string(),
            path: format!(
                "/androidpublisher/v3/applications/{package_name}/inappproducts/{}",
                product.sku
            ),
            headers: self.default_headers(),
            body,
        })
    }

    /// Validate and batch-sync Google Play `inappproducts` idempotently:
    /// 1. Validates every SKU offline via `validate_play_inapp_products`.
    /// 2. Fetches existing catalog via `GET .../inappproducts`.
    /// 3. Creates missing SKUs (`POST`), updates changed SKUs (`PUT`), and skips identical SKUs.
    pub fn sync_inapp_products(
        &self,
        package_name: &str,
        products: &[PlayInAppProduct],
    ) -> Result<PlayInAppProductsSyncResult, FastlaneError> {
        let validation = validate_play_inapp_products(products);
        if !validation.valid {
            let summary: Vec<String> = validation
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.code, e.message))
                .collect();
            return Err(FastlaneError::ApiError {
                message: format!(
                    "inappproducts validation failed ({} error(s)): {}",
                    validation.errors.len(),
                    summary.join("; ")
                ),
            });
        }

        for p in products {
            if p.package_name != package_name {
                return Err(FastlaneError::ApiError {
                    message: format!(
                        "SKU '{}' packageName '{}' does not match target package '{}'",
                        p.sku, p.package_name, package_name
                    ),
                });
            }
        }

        let mut responses = Vec::new();
        let mut http_retries = 0usize;

        let (list_resp, r) =
            self.send_with_retry(&self.list_inapp_products_request(package_name))?;
        http_retries += r;
        ensure_http_2xx("inappproducts.list", &list_resp)?;
        let list_json: serde_json::Value = serde_json::from_str(&list_resp.body)?;
        responses.push(list_resp);

        let mut existing_by_sku: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        if let Some(arr) = list_json
            .get("inappproduct")
            .and_then(serde_json::Value::as_array)
        {
            for item in arr {
                if let Some(sku) = item.get("sku").and_then(serde_json::Value::as_str) {
                    existing_by_sku.insert(sku.to_string(), item.clone());
                }
            }
        }

        // Deterministic SKU order
        let mut ordered: Vec<&PlayInAppProduct> = products.iter().collect();
        ordered.sort_by(|a, b| a.sku.cmp(&b.sku));

        let mut created_skus = Vec::new();
        let mut updated_skus = Vec::new();
        let mut unchanged_skus = Vec::new();

        for product in ordered {
            let desired_val = serde_json::to_value(product)?;
            if let Some(existing_val) = existing_by_sku.get(&product.sku) {
                if existing_val == &desired_val {
                    unchanged_skus.push(product.sku.clone());
                    continue;
                }
                let req = self.update_inapp_product_request(package_name, product)?;
                let (upd_resp, r) = self.send_with_retry(&req)?;
                http_retries += r;
                ensure_http_2xx("inappproducts.update", &upd_resp)?;
                responses.push(upd_resp);
                updated_skus.push(product.sku.clone());
            } else {
                let req = self.create_inapp_product_request(package_name, product)?;
                let (crt_resp, r) = self.send_with_retry(&req)?;
                http_retries += r;
                ensure_http_2xx("inappproducts.insert", &crt_resp)?;
                responses.push(crt_resp);
                created_skus.push(product.sku.clone());
            }
        }

        let total_synced = created_skus.len() + updated_skus.len();
        Ok(PlayInAppProductsSyncResult {
            package_name: package_name.to_string(),
            created_skus,
            updated_skus,
            unchanged_skus,
            total_synced,
            http_retries,
            responses,
        })
    }
}

fn format_fraction_compact(f: f64) -> String {
    let raw = format!("{f:.6}");
    let trimmed = raw.trim_end_matches('0').trim_end_matches('.');
    trimmed.to_string()
}

fn normalize_rollout_status(status: &str, fraction: Option<&str>) -> (String, Option<String>) {
    if status == "draft" || status == "completed" {
        return (status.to_string(), None);
    }
    if status == "halted" {
        return (status.to_string(), fraction.map(String::from));
    }
    if let Some(f_str) = fraction {
        if let Ok(f) = f_str.parse::<f64>() {
            if (f - 1.0).abs() < f64::EPSILON || f >= 1.0 {
                return ("completed".to_string(), None);
            }
            if f > 0.0 && f < 1.0 {
                return ("inProgress".to_string(), Some(f_str.to_string()));
            }
        }
    }
    (status.to_string(), fraction.map(String::from))
}

// ---------------------------------------------------------------------------
// Stateful Local HTTP Mock Servers (TestFlight Chunked/Paginated + Google Play)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransientFault {
    pub method: String,
    pub path_contains: String,
    pub status_code: u16,
    #[serde(default)]
    pub retry_after: Option<String>,
    pub remaining: usize,
}

#[derive(Debug, Clone, Default)]
pub struct AscMockSeedBuild {
    pub id: String,
    pub version: String,
    pub expired: bool,
    pub localizations: BTreeMap<String, String>, // locale -> whatsNew
}

#[derive(Debug, Clone, Default)]
pub struct AscMockConfig {
    pub expected_public_key_pem: Option<String>,
    pub chunk_size: usize,
    pub page_size: usize,
    pub beta_groups: Vec<(String, String, bool)>, // (id, name, is_internal)
    pub seeded_builds: Vec<AscMockSeedBuild>,
    pub seeded_beta_testers: Vec<(String, String)>, // (id, email)
    pub transient_faults: Vec<TransientFault>,
}

struct AscMockState {
    expected_public_key_pem: Option<String>,
    chunk_size: usize,
    page_size: usize,
    apps: BTreeMap<String, String>,
    uploads: BTreeMap<String, String>,
    files: BTreeMap<String, AscMockFileState>,
    committed_builds: BTreeSet<String>,
    builds: Vec<AscMockSeedBuild>,
    beta_groups_catalog: Vec<(String, String, bool)>,
    beta_groups: BTreeMap<String, Vec<String>>,
    beta_testers_by_email: BTreeMap<String, String>, // lowercase email -> tester_id
    beta_group_testers: BTreeMap<String, BTreeSet<String>>, // group_id -> tester_ids
    localizations: BTreeMap<String, (String, String, String)>, // loc_id -> (build_id, locale, whats_new)
    faults: Vec<TransientFault>,
    next_seq: u64,
}

struct AscMockFileState {
    expected_size: usize,
    buffer: Vec<u8>,
    uploaded_chunks: BTreeSet<usize>,
    expected_chunks: usize,
    committed: bool,
}

fn check_transient_fault(
    faults: &mut [TransientFault],
    method: &str,
    path: &str,
) -> Option<MockRouteResponse> {
    for f in faults.iter_mut() {
        if f.remaining > 0 && f.method == method && path.contains(&f.path_contains) {
            f.remaining -= 1;
            let mut resp = MockRouteResponse::status_json(
                f.status_code,
                json!({ "error": format!("injected transient HTTP {}", f.status_code) }),
            );
            if let Some(ref ra) = f.retry_after {
                resp = resp.with_header("Retry-After", ra.clone());
            }
            return Some(resp);
        }
    }
    None
}

fn parse_query_usize(path: &str, key: &str) -> Option<usize> {
    let (_, query) = path.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse::<usize>().ok();
            }
        }
    }
    None
}

fn parse_query_str<'a>(path: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = path.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

/// Start a stateful local HTTP mock server implementing the App Store Connect chunked TestFlight
/// upload protocol, optional real ES256 JWT cryptographic verification, per-chunk MD5/SHA-256
/// verification, and full-file reassembly checksum validation on commit.
pub fn start_stateful_asc_mock(
    expected_public_key_pem: Option<String>,
    chunk_size: usize,
) -> Result<RecordingMockServer, FastlaneError> {
    start_stateful_asc_mock_with_config(AscMockConfig {
        expected_public_key_pem,
        chunk_size,
        page_size: 50,
        ..AscMockConfig::default()
    })
}

/// Start a configurable stateful App Store Connect mock server with paginated betaGroups & builds
/// (`links.next`), multi-locale `betaBuildLocalizations`, build expiration, and `429`/`503` fault injection.
pub fn start_stateful_asc_mock_with_config(
    config: AscMockConfig,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut committed_builds = BTreeSet::new();
    let mut localizations = BTreeMap::new();
    for b in &config.seeded_builds {
        committed_builds.insert(b.id.clone());
        for (loc, text) in &b.localizations {
            let loc_id = format!("{}-{loc}", b.id);
            localizations.insert(loc_id, (b.id.clone(), loc.clone(), text.clone()));
        }
    }

    let mut beta_testers_by_email = BTreeMap::new();
    for (tid, email) in config.seeded_beta_testers {
        beta_testers_by_email.insert(email.to_ascii_lowercase(), tid);
    }

    let mut state = AscMockState {
        expected_public_key_pem: config.expected_public_key_pem,
        chunk_size: config.chunk_size.max(1),
        page_size: config.page_size.max(1),
        apps: BTreeMap::new(),
        uploads: BTreeMap::new(),
        files: BTreeMap::new(),
        committed_builds,
        builds: config.seeded_builds,
        beta_groups_catalog: config.beta_groups,
        beta_groups: BTreeMap::new(),
        beta_testers_by_email,
        beta_group_testers: BTreeMap::new(),
        localizations,
        faults: config.transient_faults,
        next_seq: 1,
    };

    RecordingMockServer::start_with_handler(move |rec| {
        if let Some(fault_resp) = check_transient_fault(&mut state.faults, &rec.method, &rec.path) {
            return fault_resp;
        }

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

        // All /v1/* endpoints require valid ES256 Bearer JWT if configured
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

        let path_no_q = rec.path.split('?').next().unwrap_or(&rec.path);

        // 1. GET /v1/apps?filter[bundleId]=...
        if rec.method == "GET" && path_no_q == "/v1/apps" {
            let bundle_id = parse_query_str(&rec.path, "filter[bundleId]")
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

        // 1b. GET /v1/apps/{app_id}/betaGroups (paginated with links.next)
        if rec.method == "GET"
            && path_no_q.starts_with("/v1/apps/")
            && path_no_q.ends_with("/betaGroups")
        {
            let page = parse_query_usize(&rec.path, "page").unwrap_or(0);
            let start = page.saturating_mul(state.page_size);
            let end = (start + state.page_size).min(state.beta_groups_catalog.len());
            let slice = state.beta_groups_catalog.get(start..end).unwrap_or(&[]);
            let data: Vec<serde_json::Value> = slice
                .iter()
                .map(|(id, name, is_internal)| {
                    json!({
                        "id": id,
                        "type": "betaGroups",
                        "attributes": {
                            "name": name,
                            "isInternalGroup": is_internal
                        }
                    })
                })
                .collect();
            let links = if end < state.beta_groups_catalog.len() {
                json!({ "next": format!("{path_no_q}?page={}", page + 1) })
            } else {
                json!({})
            };
            return MockRouteResponse::ok_json(json!({ "data": data, "links": links }));
        }

        // 1c. GET /v1/apps/{app_id}/builds (paginated with links.next)
        if rec.method == "GET"
            && path_no_q.starts_with("/v1/apps/")
            && path_no_q.ends_with("/builds")
        {
            let page = parse_query_usize(&rec.path, "page").unwrap_or(0);
            let start = page.saturating_mul(state.page_size);
            let end = (start + state.page_size).min(state.builds.len());
            let slice = state.builds.get(start..end).unwrap_or(&[]);
            let data: Vec<serde_json::Value> = slice
                .iter()
                .map(|b| {
                    json!({
                        "id": b.id,
                        "type": "builds",
                        "attributes": {
                            "version": b.version,
                            "expired": b.expired
                        }
                    })
                })
                .collect();
            let links = if end < state.builds.len() {
                json!({ "next": format!("{path_no_q}?page={}", page + 1) })
            } else {
                json!({})
            };
            return MockRouteResponse::ok_json(json!({ "data": data, "links": links }));
        }

        // 1d. GET /v1/builds?filter[app]=...&filter[version]=...
        if rec.method == "GET" && path_no_q == "/v1/builds" {
            let ver = parse_query_str(&rec.path, "filter[version]").unwrap_or("");
            let matching: Vec<serde_json::Value> = state
                .builds
                .iter()
                .filter(|b| ver.is_empty() || b.version == ver)
                .map(|b| {
                    json!({
                        "id": b.id,
                        "type": "builds",
                        "attributes": {
                            "version": b.version,
                            "expired": b.expired
                        }
                    })
                })
                .collect();
            return MockRouteResponse::ok_json(json!({ "data": matching }));
        }

        // 1e. GET /v1/builds/{build_id}/betaBuildLocalizations
        if rec.method == "GET"
            && path_no_q.starts_with("/v1/builds/")
            && path_no_q.ends_with("/betaBuildLocalizations")
        {
            let build_id = path_no_q
                .strip_prefix("/v1/builds/")
                .and_then(|s| s.strip_suffix("/betaBuildLocalizations"))
                .unwrap_or("");
            let data: Vec<serde_json::Value> = state
                .localizations
                .iter()
                .filter(|(_, (bid, _, _))| bid == build_id)
                .map(|(loc_id, (_, locale, whats_new))| {
                    json!({
                        "id": loc_id,
                        "type": "betaBuildLocalizations",
                        "attributes": {
                            "locale": locale,
                            "whatsNew": whats_new
                        }
                    })
                })
                .collect();
            return MockRouteResponse::ok_json(json!({ "data": data }));
        }

        // 1f. PATCH /v1/builds/{build_id} (expire build)
        if rec.method == "PATCH" && path_no_q.starts_with("/v1/builds/") {
            let build_id = path_no_q.strip_prefix("/v1/builds/").unwrap_or("");
            let expired = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/expired"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if let Some(b) = state.builds.iter_mut().find(|b| b.id == build_id) {
                b.expired = expired;
                return MockRouteResponse::ok_json(json!({
                    "data": {
                        "id": b.id,
                        "type": "builds",
                        "attributes": { "expired": b.expired }
                    }
                }));
            }
            return MockRouteResponse::status_json(404, json!({ "error": "build not found" }));
        }

        // 2. POST /v1/buildUploads
        if rec.method == "POST" && path_no_q == "/v1/buildUploads" {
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
        if rec.method == "POST" && path_no_q == "/v1/buildUploadFiles" {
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
        if rec.method == "PATCH" && path_no_q.starts_with("/v1/buildUploadFiles/") {
            let file_id = path_no_q
                .strip_prefix("/v1/buildUploadFiles/")
                .unwrap_or("");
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

        // 5a. POST /v1/betaBuildLocalizations (create new locale)
        if rec.method == "POST" && path_no_q == "/v1/betaBuildLocalizations" {
            let build_id = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/relationships/build/data/id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let locale = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/locale"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("en-US")
                .to_string();
            let whats_new = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/whatsNew"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let loc_id = format!("{build_id}-{locale}");
            state.localizations.insert(
                loc_id.clone(),
                (build_id, locale.clone(), whats_new.clone()),
            );
            return MockRouteResponse::created_json(json!({
                "data": {
                    "id": loc_id,
                    "type": "betaBuildLocalizations",
                    "attributes": { "locale": locale, "whatsNew": whats_new }
                }
            }));
        }

        // 5b. PATCH /v1/betaBuildLocalizations/{loc_id}
        if rec.method == "PATCH" && path_no_q.starts_with("/v1/betaBuildLocalizations/") {
            let loc_id = path_no_q
                .strip_prefix("/v1/betaBuildLocalizations/")
                .unwrap_or("");
            if let Some(wn) = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/whatsNew"))
                .and_then(serde_json::Value::as_str)
            {
                if let Some(entry) = state.localizations.get_mut(loc_id) {
                    entry.2 = wn.to_string();
                }
            }
            return MockRouteResponse::ok_json(json!({
                "data": { "id": loc_id, "type": "betaBuildLocalizations" }
            }));
        }

        // 6b. POST /v1/betaTesters (bulk TestFlight tester creation with 409 Conflict on duplicate email)
        if rec.method == "POST" && path_no_q == "/v1/betaTesters" {
            let email = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/email"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if email.is_empty() {
                return MockRouteResponse::status_json(
                    400,
                    json!({
                        "errors": [{
                            "status": "400",
                            "code": "ENTITY_ERROR.ATTRIBUTE.REQUIRED",
                            "title": "Email is required."
                        }]
                    }),
                );
            }
            if state.beta_testers_by_email.contains_key(&email) {
                return MockRouteResponse::status_json(
                    409,
                    json!({
                        "errors": [{
                            "status": "409",
                            "code": "ENTITY_ERROR.ATTRIBUTE.INVALID.DUPLICATE",
                            "title": "An entity with this email already exists."
                        }]
                    }),
                );
            }
            let tid = format!("tester-{}", state.next_seq);
            state.next_seq += 1;
            state
                .beta_testers_by_email
                .insert(email.clone(), tid.clone());
            if let Some(groups_arr) = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/relationships/betaGroups/data"))
                .and_then(serde_json::Value::as_array)
            {
                for g in groups_arr {
                    if let Some(gid) = g.get("id").and_then(serde_json::Value::as_str) {
                        state
                            .beta_group_testers
                            .entry(gid.to_string())
                            .or_default()
                            .insert(tid.clone());
                    }
                }
            }
            let first = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/firstName"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let last = rec
                .json_body
                .as_ref()
                .and_then(|j| j.pointer("/data/attributes/lastName"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            return MockRouteResponse::created_json(json!({
                "data": {
                    "id": tid,
                    "type": "betaTesters",
                    "attributes": {
                        "email": email,
                        "firstName": first,
                        "lastName": last
                    }
                }
            }));
        }

        // 6c. GET /v1/betaTesters?filter[email]=...
        if rec.method == "GET" && path_no_q == "/v1/betaTesters" {
            let filter_email = parse_query_str(&rec.path, "filter[email]")
                .unwrap_or("")
                .to_ascii_lowercase();
            let data: Vec<serde_json::Value> = state
                .beta_testers_by_email
                .iter()
                .filter(|(e, _)| filter_email.is_empty() || **e == filter_email)
                .map(|(e, tid)| {
                    json!({
                        "id": tid,
                        "type": "betaTesters",
                        "attributes": { "email": e }
                    })
                })
                .collect();
            return MockRouteResponse::ok_json(json!({ "data": data }));
        }

        // 6d. POST /v1/betaGroups/{group_id}/relationships/betaTesters
        if rec.method == "POST"
            && path_no_q.starts_with("/v1/betaGroups/")
            && path_no_q.ends_with("/relationships/betaTesters")
        {
            let group_id = path_no_q
                .strip_prefix("/v1/betaGroups/")
                .and_then(|s| s.strip_suffix("/relationships/betaTesters"))
                .unwrap_or("")
                .to_string();
            if let Some(arr) = rec
                .json_body
                .as_ref()
                .and_then(|j| j.get("data"))
                .and_then(serde_json::Value::as_array)
            {
                for item in arr {
                    if let Some(tid) = item.get("id").and_then(serde_json::Value::as_str) {
                        state
                            .beta_group_testers
                            .entry(group_id.clone())
                            .or_default()
                            .insert(tid.to_string());
                    }
                }
            }
            return MockRouteResponse::ok_json(json!({ "ok": true, "groupId": group_id }));
        }

        // 6. POST /v1/betaGroups/{group_id}/relationships/builds
        if rec.method == "POST"
            && path_no_q.starts_with("/v1/betaGroups/")
            && path_no_q.ends_with("/relationships/builds")
        {
            let group_id = path_no_q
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
        if rec.method == "POST" && path_no_q == "/v1/betaAppReviewSubmissions" {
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

#[derive(Debug, Clone, Default)]
pub struct GplayMockConfig {
    pub expected_rsa_public_key_pem: Option<String>,
    pub starting_version_code: i64,
    pub seeded_tracks: BTreeMap<String, serde_json::Value>,
    pub seeded_inapp_products: BTreeMap<String, serde_json::Value>,
    pub transient_faults: Vec<TransientFault>,
}

struct GplayEditState {
    package_name: String,
    uploaded_versions: BTreeSet<i64>,
    deobfuscation_files: BTreeMap<(i64, String), String>,
    tracks_updated: BTreeMap<String, serde_json::Value>,
    committed: bool,
}

struct GplayMockState {
    expected_rsa_public_key_pem: Option<String>,
    issued_tokens: BTreeSet<String>,
    edits: BTreeMap<String, GplayEditState>,
    committed_tracks: BTreeMap<String, serde_json::Value>,
    inapp_products: BTreeMap<String, serde_json::Value>,
    known_versions: BTreeSet<i64>,
    faults: Vec<TransientFault>,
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
    start_stateful_gplay_mock_with_config(GplayMockConfig {
        expected_rsa_public_key_pem,
        starting_version_code,
        ..GplayMockConfig::default()
    })
}

/// Start a configurable stateful Google Play mock server supporting multi-track promotion,
/// staged rollout updates (`0.1` -> `0.5` -> `1.0`), `inAppUpdatePriority` (0..=5),
/// `draft`/`inProgress`/`completed` validation, and `409`/`429` transient fault injection.
pub fn start_stateful_gplay_mock_with_config(
    config: GplayMockConfig,
) -> Result<RecordingMockServer, FastlaneError> {
    let mut known_versions = BTreeSet::new();
    for track_val in config.seeded_tracks.values() {
        if let Some(vcs) = track_val
            .pointer("/releases/0/versionCodes")
            .and_then(serde_json::Value::as_array)
        {
            for vc in vcs {
                if let Some(n) = vc
                    .as_str()
                    .and_then(|s| s.parse::<i64>().ok())
                    .or_else(|| vc.as_i64())
                {
                    known_versions.insert(n);
                }
            }
        }
    }

    let mut state = GplayMockState {
        expected_rsa_public_key_pem: config.expected_rsa_public_key_pem,
        issued_tokens: BTreeSet::new(),
        edits: BTreeMap::new(),
        committed_tracks: config.seeded_tracks,
        inapp_products: config.seeded_inapp_products,
        known_versions,
        faults: config.transient_faults,
        next_edit_seq: 1,
        next_version_code: config.starting_version_code.max(1),
    };

    RecordingMockServer::start_with_handler(move |rec| {
        if let Some(fault_resp) = check_transient_fault(&mut state.faults, &rec.method, &rec.path) {
            return fault_resp;
        }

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
                    uploaded_versions: state.known_versions.clone(),
                    deobfuscation_files: BTreeMap::new(),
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

        // 2a. POST /upload/androidpublisher/v3/applications/{pkg}/edits/{edit_id}/apks/{vc}/deobfuscationfiles/{type}?uploadType=media
        if rec.method == "POST"
            && rec
                .path
                .starts_with("/upload/androidpublisher/v3/applications/")
            && rec.path.contains("/deobfuscationfiles/")
        {
            let path_no_q = rec.path.split('?').next().unwrap_or(&rec.path);
            let rest = path_no_q
                .strip_prefix("/upload/androidpublisher/v3/applications/")
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            // Expected: {pkg}/edits/{edit_id}/apks/{vc}/deobfuscationfiles/{type} -> 7 parts
            if parts.len() != 7
                || parts.get(1).copied() != Some("edits")
                || parts.get(3).copied() != Some("apks")
                || parts.get(5).copied() != Some("deobfuscationfiles")
            {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid deobfuscationfiles upload path" }),
                );
            }
            let pkg = parts.first().copied().unwrap_or("");
            let edit_id = parts.get(2).copied().unwrap_or("");
            let vc: i64 = match parts.get(4).and_then(|s| s.parse::<i64>().ok()) {
                Some(v) => v,
                None => {
                    return MockRouteResponse::status_json(
                        400,
                        json!({ "error": "invalid apkVersionCode" }),
                    );
                }
            };
            let sym_type = parts.get(6).copied().unwrap_or("");
            if sym_type != "proguard" && sym_type != "nativeCode" {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": format!("unsupported deobfuscationFileType '{sym_type}'") }),
                );
            }
            let Some(edit) = state.edits.get_mut(edit_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "edit not found" }));
            };
            if edit.committed || edit.package_name != pkg {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": "edit closed or package mismatch" }),
                );
            }
            if !edit.uploaded_versions.contains(&vc) {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": format!("versionCode {vc} not found in edit {edit_id}") }),
                );
            }
            if rec.raw_body.is_empty() {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "deobfuscation file body is empty" }),
                );
            }
            let actual_sha = hex_encode(&sha256(&rec.raw_body));
            let actual_md5_b64 = base64_encode(&md5_digest(&rec.raw_body));
            if let Some(expected_sha) = rec.headers.get("x-upload-content-sha256") {
                if expected_sha != &actual_sha {
                    return MockRouteResponse::status_json(
                        400,
                        json!({ "error": "deobfuscation file SHA-256 mismatch" }),
                    );
                }
            }
            if let Some(expected_md5) = rec.headers.get("content-md5") {
                if expected_md5 != &actual_md5_b64 {
                    return MockRouteResponse::status_json(
                        400,
                        json!({ "error": "deobfuscation file Content-MD5 mismatch" }),
                    );
                }
            }
            edit.deobfuscation_files
                .insert((vc, sym_type.to_string()), actual_sha.clone());
            return MockRouteResponse::ok_json(json!({
                "deobfuscationFile": {
                    "symbolType": sym_type
                },
                "sha256": actual_sha
            }));
        }

        // 2b. GET /androidpublisher/v3/applications/{pkg}/edits/{edit_id}/tracks/{track}
        if rec.method == "GET"
            && rec.path.starts_with("/androidpublisher/v3/applications/")
            && rec.path.contains("/tracks/")
        {
            let rest = rec
                .path
                .strip_prefix("/androidpublisher/v3/applications/")
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 5 {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid track path" }),
                );
            }
            let edit_id = parts.get(2).copied().unwrap_or("");
            let track = parts.get(4).copied().unwrap_or("");
            let Some(edit) = state.edits.get(edit_id) else {
                return MockRouteResponse::status_json(404, json!({ "error": "edit not found" }));
            };
            if let Some(t) = edit
                .tracks_updated
                .get(track)
                .or_else(|| state.committed_tracks.get(track))
            {
                return MockRouteResponse::ok_json(t.clone());
            }
            return MockRouteResponse::ok_json(json!({ "track": track, "releases": [] }));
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
                if let Some(prio) = release
                    .get("inAppUpdatePriority")
                    .and_then(serde_json::Value::as_i64)
                {
                    if !(0..=5).contains(&prio) {
                        return MockRouteResponse::status_json(
                            400,
                            json!({ "error": "inAppUpdatePriority must be 0..=5" }),
                        );
                    }
                }
                let status = release.get("status").and_then(serde_json::Value::as_str);
                if status == Some("inProgress") || status == Some("halted") {
                    let frac = release
                        .get("userFraction")
                        .and_then(serde_json::Value::as_f64);
                    if !matches!(frac, Some(f) if f > 0.0 && f < 1.0) {
                        return MockRouteResponse::status_json(
                            400,
                            json!({ "error": format!("{} rollout requires 0 < userFraction < 1", status.unwrap_or("staged")) }),
                        );
                    }
                }
                if status == Some("completed") && release.get("userFraction").is_some() {
                    return MockRouteResponse::status_json(
                        400,
                        json!({ "error": "completed release must not specify userFraction" }),
                    );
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
            for vc in &edit.uploaded_versions {
                state.known_versions.insert(*vc);
            }
            for (t, v) in &edit.tracks_updated {
                state.committed_tracks.insert(t.clone(), v.clone());
            }
            return MockRouteResponse::ok_json(json!({ "id": edit_id }));
        }

        // 5. GET /androidpublisher/v3/applications/{pkg}/inappproducts
        if rec.method == "GET"
            && rec.path.starts_with("/androidpublisher/v3/applications/")
            && rec.path.ends_with("/inappproducts")
        {
            let items: Vec<serde_json::Value> = state.inapp_products.values().cloned().collect();
            return MockRouteResponse::ok_json(json!({ "inappproduct": items }));
        }

        // 6. POST /androidpublisher/v3/applications/{pkg}/inappproducts
        if rec.method == "POST"
            && rec.path.starts_with("/androidpublisher/v3/applications/")
            && rec.path.ends_with("/inappproducts")
        {
            let Some(body) = rec.json_body.as_ref() else {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "missing JSON body" }),
                );
            };
            let Some(sku) = body.get("sku").and_then(serde_json::Value::as_str) else {
                return MockRouteResponse::status_json(400, json!({ "error": "missing sku" }));
            };
            if state.inapp_products.contains_key(sku) {
                return MockRouteResponse::status_json(
                    409,
                    json!({ "error": format!("inappproduct '{sku}' already exists") }),
                );
            }
            state.inapp_products.insert(sku.to_string(), body.clone());
            return MockRouteResponse::ok_json(body.clone());
        }

        // 7. PUT /androidpublisher/v3/applications/{pkg}/inappproducts/{sku}
        if rec.method == "PUT"
            && rec.path.starts_with("/androidpublisher/v3/applications/")
            && rec.path.contains("/inappproducts/")
        {
            let rest = rec
                .path
                .strip_prefix("/androidpublisher/v3/applications/")
                .unwrap_or("");
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() != 3 || parts.get(1).copied() != Some("inappproducts") {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "invalid inappproduct update path" }),
                );
            }
            let sku = parts.get(2).copied().unwrap_or("");
            if !state.inapp_products.contains_key(sku) {
                return MockRouteResponse::status_json(
                    404,
                    json!({ "error": format!("inappproduct '{sku}' not found") }),
                );
            }
            let Some(body) = rec.json_body.as_ref() else {
                return MockRouteResponse::status_json(
                    400,
                    json!({ "error": "missing JSON body" }),
                );
            };
            state.inapp_products.insert(sku.to_string(), body.clone());
            return MockRouteResponse::ok_json(body.clone());
        }

        MockRouteResponse::status_json(
            404,
            json!({ "error": format!("unhandled route {} {}", rec.method, rec.path) }),
        )
    })
}

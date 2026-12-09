use crate::crypto::{base64url_decode, base64url_encode, hmac_sha256};
use crate::error::FastlaneError;
use crate::http::{send_http_request, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

pub const APP_STORE_CONNECT_BASE_URL: &str = "https://api.appstoreconnect.apple.com";
pub const APP_STORE_CONNECT_AUDIENCE: &str = "appstoreconnect-v1";
pub const APP_STORE_CONNECT_MAX_TTL_SECS: u64 = 1200;

pub const GOOGLE_PLAY_BASE_URL: &str = "https://androidpublisher.googleapis.com";
pub const GOOGLE_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_PLAY_SCOPE: &str = "https://www.googleapis.com/auth/androidpublisher";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtHeader {
    pub alg: String,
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

    /// Build a deterministic 3-part ES256-shaped JWT using a deterministic 64-byte signature
    /// derived from `key_material` for dry-runs and local HTTP mock verification.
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
            responses.push(loc_resp);
        }

        // 4. Optional beta group assignment
        if let Some(ref group_id) = params.beta_group_id {
            let group_resp = send_http_request(
                &self.base_url,
                &self.add_build_to_beta_group_request(group_id, &build_id),
            )?;
            responses.push(group_resp);
        }

        // 5. Optional beta app review submission
        if params.submit_for_review {
            let review_resp = send_http_request(
                &self.base_url,
                &self.submit_for_beta_review_request(&build_id),
            )?;
            responses.push(review_resp);
        }

        Ok(TestFlightWorkflowResult {
            app_id,
            build_id,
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

impl GooglePlayServiceAccountJwt {
    pub fn build_assertion_signing_input(&self) -> Result<String, FastlaneError> {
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
        let header = json!({
            "alg": "RS256",
            "typ": "JWT"
        });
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
        responses.push(track_resp);

        // 4. Commit edit
        let commit_resp = send_http_request(
            &self.base_url,
            &self.commit_edit_request(&params.package_name, &edit_id),
        )?;
        responses.push(commit_resp);

        Ok(PlayWorkflowResult {
            edit_id,
            uploaded_version_code,
            responses,
        })
    }
}

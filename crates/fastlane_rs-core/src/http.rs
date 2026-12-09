use crate::error::FastlaneError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub json_body: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MockRouteResponse {
    pub status_code: u16,
    pub body: String,
    pub content_type: String,
}

impl MockRouteResponse {
    pub fn ok_json(body: serde_json::Value) -> Self {
        Self {
            status_code: 200,
            body: body.to_string(),
            content_type: "application/json".to_string(),
        }
    }

    pub fn created_json(body: serde_json::Value) -> Self {
        Self {
            status_code: 201,
            body: body.to_string(),
            content_type: "application/json".to_string(),
        }
    }

    pub fn status_json(status_code: u16, body: serde_json::Value) -> Self {
        Self {
            status_code,
            body: body.to_string(),
            content_type: "application/json".to_string(),
        }
    }
}

pub fn parse_http_host_port(base_url: &str) -> Result<String, FastlaneError> {
    let stripped = base_url
        .strip_prefix("http://")
        .ok_or_else(|| FastlaneError::HttpError {
            message: format!("only http:// URLs are supported by built-in TCP client: {base_url}"),
        })?;
    let host_port = stripped.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return Err(FastlaneError::HttpError {
            message: format!("empty host in URL: {base_url}"),
        });
    }
    if host_port.contains(':') {
        Ok(host_port.to_string())
    } else {
        Ok(format!("{host_port}:80"))
    }
}

/// Split an `http://host:port/path?query` URL into `(base_url, path_and_query)`.
pub fn split_http_url(url: &str) -> Result<(String, String), FastlaneError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| FastlaneError::HttpError {
            message: format!("expected http:// URL, got: {url}"),
        })?;
    match rest.find('/') {
        Some(slash) => {
            let host = rest.get(..slash).unwrap_or("");
            let path = rest.get(slash..).unwrap_or("/");
            Ok((format!("http://{host}"), path.to_string()))
        }
        None => Ok((format!("http://{rest}"), "/".to_string())),
    }
}

pub fn send_http_request(base_url: &str, req: &HttpRequest) -> Result<HttpResponse, FastlaneError> {
    send_http_request_binary(
        base_url,
        &req.method,
        &req.path,
        &req.headers,
        req.body.as_bytes(),
    )
}

pub fn send_http_request_binary(
    base_url: &str,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<HttpResponse, FastlaneError> {
    let host_port = parse_http_host_port(base_url)?;
    let mut stream = TcpStream::connect(&host_port).map_err(|e| FastlaneError::HttpError {
        message: format!("failed to connect to {host_port}: {e}"),
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if !headers.contains_key("Host") && !headers.contains_key("host") {
        head.push_str(&format!("Host: {host_port}\r\n"));
    }
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Connection: close\r\n\r\n");

    let mut wire = Vec::with_capacity(head.len() + body.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body);

    stream
        .write_all(&wire)
        .map_err(|e| FastlaneError::HttpError {
            message: format!("failed writing HTTP request: {e}"),
        })?;
    stream.flush().map_err(|e| FastlaneError::HttpError {
        message: format!("failed flushing HTTP request: {e}"),
    })?;

    let mut response_bytes = Vec::new();
    stream
        .read_to_end(&mut response_bytes)
        .map_err(|e| FastlaneError::HttpError {
            message: format!("failed reading HTTP response: {e}"),
        })?;

    let response_text = String::from_utf8_lossy(&response_bytes);
    let (resp_head, resp_body) =
        response_text
            .split_once("\r\n\r\n")
            .ok_or_else(|| FastlaneError::HttpError {
                message: "malformed HTTP response: missing header separator".to_string(),
            })?;

    let mut lines = resp_head.lines();
    let status_line = lines.next().ok_or_else(|| FastlaneError::HttpError {
        message: "malformed HTTP response: missing status line".to_string(),
    })?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| FastlaneError::HttpError {
            message: format!("malformed HTTP status line: {status_line}"),
        })?;

    let mut resp_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    Ok(HttpResponse {
        status_code,
        headers: resp_headers,
        body: resp_body.to_string(),
    })
}

pub struct RecordingMockServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: Option<JoinHandle<()>>,
}

impl RecordingMockServer {
    pub fn start(
        routes: BTreeMap<(String, String), MockRouteResponse>,
    ) -> Result<Self, FastlaneError> {
        Self::start_with_handler(move |rec| {
            routes
                .get(&(rec.method.clone(), rec.path.clone()))
                .or_else(|| {
                    let path_no_query = rec.path.split('?').next().unwrap_or(&rec.path).to_string();
                    routes.get(&(rec.method.clone(), path_no_query))
                })
                .cloned()
                .unwrap_or_else(|| MockRouteResponse {
                    status_code: 200,
                    body: r#"{"ok":true}"#.to_string(),
                    content_type: "application/json".to_string(),
                })
        })
    }

    pub fn start_with_handler<F>(mut handler: F) -> Result<Self, FastlaneError>
    where
        F: FnMut(&RecordedRequest) -> MockRouteResponse + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| FastlaneError::HttpError {
            message: format!("failed binding local mock server: {e}"),
        })?;
        let addr = listener
            .local_addr()
            .map_err(|e| FastlaneError::HttpError {
                message: format!("failed reading local mock server address: {e}"),
            })?;

        let stop = Arc::new(AtomicBool::new(false));
        let recorded = Arc::new(Mutex::new(Vec::new()));

        let stop_bg = Arc::clone(&stop);
        let recorded_bg = Arc::clone(&recorded);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_bg.load(Ordering::Relaxed) {
                            break;
                        }
                        handle_connection(stream, &mut handler, &recorded_bg);
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            recorded,
            handle: Some(handle),
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn finish(mut self) -> Vec<RecordedRequest> {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.recorded
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl Drop for RecordingMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = TcpStream::connect(self.addr);
            let _ = handle.join();
        }
    }
}

fn handle_connection<F>(
    mut stream: TcpStream,
    handler: &mut F,
    recorded: &Arc<Mutex<Vec<RecordedRequest>>>,
) where
    F: FnMut(&RecordedRequest) -> MockRouteResponse,
{
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.trim().is_empty() {
        return;
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let key_lower = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_string();
                    if key_lower == "content-length" {
                        content_length = val.parse::<usize>().unwrap_or(0);
                    }
                    headers.insert(key_lower, val);
                }
            }
        }
    }

    let mut body_bytes = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body_bytes).is_err() {
        return;
    }
    let body = String::from_utf8_lossy(&body_bytes).to_string();
    let json_body = serde_json::from_str::<serde_json::Value>(&body).ok();

    let rec = RecordedRequest {
        method,
        path,
        headers,
        body,
        json_body,
        raw_body: body_bytes,
    };

    if let Ok(mut guard) = recorded.lock() {
        guard.push(rec.clone());
    }

    let resp = handler(&rec);

    let reason = match resp.status_code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        _ => "OK",
    };

    let wire = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp.status_code,
        reason,
        resp.content_type,
        resp.body.len(),
        resp.body
    );
    let _ = stream.write_all(wire.as_bytes());
    let _ = stream.flush();
}

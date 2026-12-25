//! Narrow HTTP client for a supervised, local OpenCode server.
//!
//! This module deliberately does not expose a generic request primitive. Every
//! reachable endpoint is listed below and every request is bound to one
//! workspace through OpenCode's `directory` query parameter.

#![allow(dead_code)]

use reqwest::{Method, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BYTES: usize = 16 * 1024;
const MAX_MESSAGES: u16 = 500;

#[derive(Clone)]
pub(crate) struct OpenCodeClient {
    http: reqwest::Client,
    base_url: Url,
    username: String,
    password: String,
    workspace: PathBuf,
}

impl fmt::Debug for OpenCodeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenCodeClient")
            .field("base_url", &self.base_url)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("workspace", &self.workspace)
            .finish()
    }
}

#[derive(Debug)]
pub(crate) enum OpenCodeClientError {
    InvalidConfiguration(&'static str),
    Transport,
    HttpStatus(u16),
    ResponseTooLarge,
    InvalidResponse,
}

impl fmt::Display for OpenCodeClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(reason) => write!(f, "invalid OpenCode configuration: {reason}"),
            Self::Transport => f.write_str("OpenCode is unavailable"),
            Self::HttpStatus(code) => write!(f, "OpenCode returned HTTP status {code}"),
            Self::ResponseTooLarge => f.write_str("OpenCode response exceeded the size limit"),
            Self::InvalidResponse => f.write_str("OpenCode returned an invalid response"),
        }
    }
}

impl std::error::Error for OpenCodeClientError {}

pub(crate) type ClientResult<T> = Result<T, OpenCodeClientError>;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct Health {
    pub healthy: bool,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Session {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    #[serde(rename = "parentID", alias = "parentId")]
    pub parent_id: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct SessionStatus(pub Value);

impl SessionStatus {
    /// OpenCode exposes `idle`, `busy`, and `retry`. Only an explicit idle
    /// value is terminal; retry still represents active work.
    pub(crate) fn is_idle(&self) -> bool {
        match &self.0 {
            Value::String(value) => value.eq_ignore_ascii_case("idle"),
            Value::Object(value) => value.get("type").or_else(|| value.get("status"))
                .and_then(Value::as_str).is_some_and(|value| value.eq_ignore_ascii_case("idle")),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Message {
    pub info: Value,
    #[serde(default)]
    pub parts: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FileDiff {
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
    #[serde(default)]
    pub additions: Option<u64>,
    #[serde(default)]
    pub deletions: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OpenCodeEvent {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub properties: Value,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PromptRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSelection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub parts: Vec<PromptPart>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ModelSelection {
    #[serde(rename = "providerID")]
    pub provider_id: String,
    #[serde(rename = "modelID")]
    pub model_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(crate) enum PromptPart {
    Text { text: String },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSessionRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
}

impl OpenCodeClient {
    pub(crate) fn new(
        base_url: &str,
        username: String,
        password: String,
        workspace: PathBuf,
    ) -> ClientResult<Self> {
        let base_url = validate_base_url(base_url)?;
        if username.is_empty() || password.is_empty() {
            return Err(OpenCodeClientError::InvalidConfiguration("Basic authentication is required"));
        }
        let workspace = validate_workspace(&workspace)?;
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .build()
            .map_err(|_| OpenCodeClientError::InvalidConfiguration("HTTP client could not be created"))?;
        Ok(Self { http, base_url, username, password, workspace })
    }

    pub(crate) async fn health(&self) -> ClientResult<Health> {
        self.json(Method::GET, &["global", "health"], &[], Option::<&()>::None).await
    }

    pub(crate) async fn create_session(&self, title: Option<&str>) -> ClientResult<Session> {
        self.json(Method::POST, &["session"], &self.workspace_query(), Some(&CreateSessionRequest { title })).await
    }

    pub(crate) async fn prompt_async(&self, session_id: &str, prompt: &PromptRequest) -> ClientResult<()> {
        validate_id(session_id)?;
        let response = self.request(Method::POST, &["session", session_id, "prompt_async"], &self.workspace_query())
            .json(prompt).send().await.map_err(|_| OpenCodeClientError::Transport)?;
        expect_empty_success(response, StatusCode::NO_CONTENT).await
    }

    pub(crate) async fn session_status(&self) -> ClientResult<BTreeMap<String, SessionStatus>> {
        self.json(Method::GET, &["session", "status"], &self.workspace_query(), Option::<&()>::None).await
    }

    pub(crate) async fn messages(&self, session_id: &str, limit: u16) -> ClientResult<Vec<Message>> {
        validate_id(session_id)?;
        if limit == 0 || limit > MAX_MESSAGES {
            return Err(OpenCodeClientError::InvalidConfiguration("message limit must be between 1 and 500"));
        }
        let mut query = self.workspace_query();
        query.push(("limit", limit.to_string()));
        self.json(Method::GET, &["session", session_id, "message"], &query, Option::<&()>::None).await
    }

    pub(crate) async fn diff(&self, session_id: &str) -> ClientResult<Vec<FileDiff>> {
        validate_id(session_id)?;
        self.json(Method::GET, &["session", session_id, "diff"], &self.workspace_query(), Option::<&()>::None).await
    }

    pub(crate) async fn abort(&self, session_id: &str) -> ClientResult<bool> {
        validate_id(session_id)?;
        self.json(Method::POST, &["session", session_id, "abort"], &self.workspace_query(), Option::<&()>::None).await
    }

    /// Opens the fixed, workspace-bound SSE endpoint. Consumers must process
    /// chunks incrementally and apply their own event-count/lifetime bound.
    pub(crate) async fn event_stream(&self) -> ClientResult<reqwest::Response> {
        let response = self.request(Method::GET, &["event"], &self.workspace_query())
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .timeout(Duration::from_secs(60))
            .send().await.map_err(|_| OpenCodeClientError::Transport)?;
        if !response.status().is_success() {
            return Err(status_error(response).await);
        }
        Ok(response)
    }

    fn workspace_query(&self) -> Vec<(&'static str, String)> {
        vec![("directory", self.workspace.to_string_lossy().into_owned())]
    }

    fn request(&self, method: Method, segments: &[&str], query: &[(&str, String)]) -> reqwest::RequestBuilder {
        let mut url = self.base_url.clone();
        {
            let mut path = url.path_segments_mut().expect("validated base URL");
            path.clear();
            for segment in segments { path.push(segment); }
        }
        url.query_pairs_mut().extend_pairs(query.iter().map(|(key, value)| (*key, value.as_str())));
        self.http.request(method, url).basic_auth(&self.username, Some(&self.password))
    }

    async fn json<T, B>(&self, method: Method, segments: &[&str], query: &[(&str, String)], body: Option<&B>) -> ClientResult<T>
    where T: DeserializeOwned, B: Serialize + ?Sized {
        let mut request = self.request(method, segments, query);
        if let Some(body) = body { request = request.json(body); }
        let response = request.send().await.map_err(|_| OpenCodeClientError::Transport)?;
        if !response.status().is_success() { return Err(status_error(response).await); }
        let bytes = read_bounded(response, MAX_JSON_BYTES).await?;
        serde_json::from_slice(&bytes).map_err(|_| OpenCodeClientError::InvalidResponse)
    }
}

pub(crate) fn parse_sse_data(data: &str) -> ClientResult<OpenCodeEvent> {
    if data.len() > MAX_JSON_BYTES { return Err(OpenCodeClientError::ResponseTooLarge); }
    serde_json::from_str(data).map_err(|_| OpenCodeClientError::InvalidResponse)
}

fn validate_base_url(input: &str) -> ClientResult<Url> {
    let mut url = Url::parse(input).map_err(|_| OpenCodeClientError::InvalidConfiguration("server URL is invalid"))?;
    if url.scheme() != "http" { return Err(OpenCodeClientError::InvalidConfiguration("server must use HTTP on loopback")); }
    let host_ok = url
        .host_str()
        .map(|host| host.trim_matches(|character| character == '[' || character == ']'))
        .and_then(|host| host.parse::<IpAddr>().ok())
        .is_some_and(|address| address.is_loopback());
    if !host_ok { return Err(OpenCodeClientError::InvalidConfiguration("server must be on loopback")); }
    if !url.username().is_empty() || url.password().is_some() { return Err(OpenCodeClientError::InvalidConfiguration("credentials must not be embedded in URL")); }
    if url.port().is_none() { return Err(OpenCodeClientError::InvalidConfiguration("server port is required")); }
    if url.query().is_some() || url.fragment().is_some() || !matches!(url.path(), "" | "/") {
        return Err(OpenCodeClientError::InvalidConfiguration("server URL must not contain a path, query, or fragment"));
    }
    url.set_path("/");
    Ok(url)
}

fn validate_workspace(path: &Path) -> ClientResult<PathBuf> {
    if !path.is_absolute() { return Err(OpenCodeClientError::InvalidConfiguration("workspace must be absolute")); }
    let canonical = path.canonicalize().map_err(|_| OpenCodeClientError::InvalidConfiguration("workspace does not exist"))?;
    if !canonical.is_dir() { return Err(OpenCodeClientError::InvalidConfiguration("workspace must be a directory")); }
    Ok(canonical)
}

fn validate_id(id: &str) -> ClientResult<()> {
    let safe = !id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if safe { Ok(()) } else { Err(OpenCodeClientError::InvalidConfiguration("session ID is invalid")) }
}

async fn expect_empty_success(response: reqwest::Response, expected: StatusCode) -> ClientResult<()> {
    if response.status() == expected || response.status().is_success() {
        let _ = read_bounded(response, MAX_ERROR_BYTES).await?;
        Ok(())
    } else { Err(status_error(response).await) }
}

async fn status_error(response: reqwest::Response) -> OpenCodeClientError {
    let status = response.status().as_u16();
    // Drain a small, bounded body but intentionally never expose it: an
    // upstream error can contain prompts, paths, credentials, or source code.
    let _ = read_bounded(response, MAX_ERROR_BYTES).await;
    OpenCodeClientError::HttpStatus(status)
}

async fn read_bounded(mut response: reqwest::Response, limit: usize) -> ClientResult<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| OpenCodeClientError::Transport)? {
        if bytes.len().saturating_add(chunk.len()) > limit { return Err(OpenCodeClientError::ResponseTooLarge); }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_explicit_loopback_http_urls() {
        assert!(validate_base_url("http://127.0.0.1:4096").is_ok());
        assert!(validate_base_url("http://[::1]:4096").is_ok());
        for invalid in [
            "https://127.0.0.1:4096", "http://localhost:4096", "http://192.168.1.2:4096", "http://example.com:4096",
            "http://127.0.0.1", "http://user:secret@127.0.0.1:4096", "http://127.0.0.1:4096/doc",
            "http://127.0.0.1:4096?x=y", "http://127.0.0.1:4096/#fragment",
        ] { assert!(validate_base_url(invalid).is_err(), "accepted {invalid}"); }
    }

    #[test]
    fn validates_session_ids_against_path_injection() {
        for valid in ["ses_123", "abc-DEF-987"] { assert!(validate_id(valid).is_ok()); }
        for invalid in ["", "../session", "a/b", "id?directory=x", "white space"] { assert!(validate_id(invalid).is_err()); }
    }

    #[test]
    fn serializes_prompt_using_official_camel_case_shape() {
        let request = PromptRequest {
            model: Some(ModelSelection { provider_id: "ollama".into(), model_id: "qwen3-coder".into() }),
            agent: Some("build".into()),
            parts: vec![PromptPart::Text { text: "Inspect the repository".into() }],
        };
        let value = serde_json::to_value(request).unwrap();
        assert_eq!(value["model"]["providerID"], "ollama");
        assert_eq!(value["model"]["modelID"], "qwen3-coder");
        assert_eq!(value["parts"][0]["type"], "text");
    }

    #[test]
    fn parses_events_tolerantly() {
        let event = parse_sse_data(r#"{"type":"session.updated","properties":{"id":"ses_1"},"newField":true}"#).unwrap();
        assert_eq!(event.kind, "session.updated");
        assert_eq!(event.extra["newField"], true);
    }

    #[test]
    fn only_explicit_idle_session_status_is_terminal() {
        for value in [serde_json::json!({"type": "idle"}), serde_json::json!("idle")] {
            assert!(SessionStatus(value).is_idle());
        }
        for value in [
            serde_json::json!({"type": "busy"}),
            serde_json::json!({"type": "retry", "attempt": 2}),
            serde_json::json!("retry"),
            serde_json::json!({}),
        ] {
            assert!(!SessionStatus(value).is_idle());
        }
    }

    #[test]
    fn debug_output_redacts_authentication() {
        let workspace = std::env::current_dir().unwrap();
        let client = OpenCodeClient::new("http://127.0.0.1:4096", "private-user".into(), "private-password".into(), workspace).unwrap();
        let debug = format!("{client:?}");
        assert!(!debug.contains("private-user"));
        assert!(!debug.contains("private-password"));
        assert!(debug.contains("<redacted>"));
    }
}

//! Restricted lifecycle management for an optional OpenCode sidecar.
//!
//! This is deliberately not a general process runner.  The executable must be
//! an explicitly configured, canonical file below an application-owned install
//! root and its version must match the configured pin before it is started.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::{Deref, DerefMut};

#[cfg(windows)]
#[path = "opencode_job.rs"]
pub(crate) mod opencode_job;
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_CAPTURE_BYTES: usize = 32 * 1024;
const MAX_HEALTH_BYTES: usize = 16 * 1024;
const SIDECAR_USERNAME: &str = "daniels-ai-workshop";

fn runtime_config(model: Option<&str>, ollama_base: &str) -> String {
    let mut config = serde_json::json!({
        "server": {"mdns": false},
        "share": "disabled",
        "autoupdate": false,
        "permission": {
            "*": "deny",
            "bash": "deny",
            "task": "deny",
            "skill": "deny",
            "lsp": "deny",
            "question": "deny",
            "webfetch": "deny",
            "websearch": "deny",
            "external_directory": "deny",
            "doom_loop": "deny",
            "edit": "allow",
            "read": "allow",
            "glob": "allow",
            "grep": "allow"
        }
    });
    if let Some(model) = model {
        // Der Basis-Endpunkt stammt aus der Ollama-Auto-Auswahl (erreichbarer Knoten
        // zuerst, sonst das eingebaute Ollama) – nicht mehr fest auf die Loopback-URL.
        let base_url = format!("{}/v1", ollama_base.trim_end_matches('/'));
        config["enabled_providers"] = serde_json::json!(["ollama"]);
        config["provider"] = serde_json::json!({"ollama": {
            "npm": "@ai-sdk/openai-compatible",
            "name": "Ollama",
            "options": {"baseURL": base_url},
            "models": {(model): {"name": model}}
        }});
    }
    config.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCodeConfig {
    /// Application-owned directory into which a separately verified installer
    /// placed OpenCode. This module never downloads or installs it.
    pub install_root: PathBuf,
    pub executable: PathBuf,
    /// Exact version pin, for example `1.0.143` (without a range or `latest`).
    pub expected_version: String,
    #[serde(default = "default_start_timeout_ms")]
    pub start_timeout_ms: u64,
}

fn default_start_timeout_ms() -> u64 {
    15_000
}

impl OpenCodeConfig {
    pub fn validate(&self) -> Result<ValidatedExecutable, SupervisorError> {
        validate_version_pin(&self.expected_version)?;
        if !(500..=120_000).contains(&self.start_timeout_ms) {
            return Err(SupervisorError::InvalidConfiguration(
                "start timeout must be between 500 and 120000 ms".into(),
            ));
        }

        let root = canonical_directory(&self.install_root)?;
        let executable = fs::canonicalize(&self.executable).map_err(|_| {
            SupervisorError::Unavailable("the configured OpenCode executable is not installed".into())
        })?;
        let metadata = fs::metadata(&executable)
            .map_err(|_| SupervisorError::Unavailable("cannot inspect OpenCode executable".into()))?;
        if !metadata.is_file() || !executable.starts_with(&root) {
            return Err(SupervisorError::InvalidExecutable(
                "OpenCode must be a file inside the configured install directory".into(),
            ));
        }
        let expected_name = if cfg!(windows) { "opencode.exe" } else { "opencode" };
        let actual_name = executable
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if !actual_name.eq_ignore_ascii_case(expected_name) {
            return Err(SupervisorError::InvalidExecutable(
                "unexpected OpenCode executable name".into(),
            ));
        }

        Ok(ValidatedExecutable { executable, root })
    }
}

fn canonical_directory(path: &Path) -> Result<PathBuf, SupervisorError> {
    let canonical = fs::canonicalize(path)
        .map_err(|_| SupervisorError::Unavailable("OpenCode install directory is unavailable".into()))?;
    if !fs::metadata(&canonical).map(|m| m.is_dir()).unwrap_or(false) {
        return Err(SupervisorError::InvalidConfiguration(
            "OpenCode install root is not a directory".into(),
        ));
    }
    Ok(canonical)
}

fn validate_version_pin(version: &str) -> Result<(), SupervisorError> {
    let valid = !version.is_empty()
        && version.len() <= 64
        && version != "latest"
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'));
    if !valid {
        return Err(SupervisorError::InvalidConfiguration(
            "OpenCode version must be an exact safe version pin".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedExecutable {
    pub executable: PathBuf,
    pub root: PathBuf,
}

/// Secret whose debug output can never disclose the credential.
pub struct SessionSecret(Vec<u8>);

impl fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionSecret([REDACTED])")
    }
}

impl SessionSecret {
    fn generate() -> Result<Self, SupervisorError> {
        let mut random = [0u8; 32];
        fill_os_random(&mut random)?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = Vec::with_capacity(64);
        for byte in random {
            encoded.push(HEX[(byte >> 4) as usize]);
            encoded.push(HEX[(byte & 0x0f) as usize]);
        }
        Ok(Self(encoded))
    }

    fn as_str(&self) -> &str {
        // Generated solely from ASCII hex characters.
        std::str::from_utf8(&self.0).expect("hex is utf-8")
    }
}

impl Drop for SessionSecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

#[cfg(unix)]
fn fill_os_random(buffer: &mut [u8]) -> Result<(), SupervisorError> {
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(buffer))
        .map_err(|_| SupervisorError::EntropyUnavailable)
}

#[cfg(windows)]
fn fill_os_random(buffer: &mut [u8]) -> Result<(), SupervisorError> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut std::ffi::c_void,
            buffer: *mut u8,
            length: u32,
            flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    // SAFETY: BCrypt receives a valid writable slice for the exact supplied
    // length; a null algorithm handle is required with the system RNG flag.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(SupervisorError::EntropyUnavailable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarState {
    Stopped,
    Starting,
    Healthy,
    Exited,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarStatus {
    pub state: SidecarState,
    pub installed: bool,
    pub version_verified: bool,
    pub pid: Option<u32>,
    pub endpoint: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCodeHealth {
    pub healthy: bool,
    pub status_code: Option<u16>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum SupervisorError {
    InvalidConfiguration(String),
    InvalidExecutable(String),
    VersionMismatch(String),
    Unavailable(String),
    AlreadyRunning(String),
    StartFailed(String),
    HealthCheckFailed(String),
    StopFailed(String),
    EntropyUnavailable,
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&public_error(self))
    }
}

impl std::error::Error for SupervisorError {}

struct RunningSidecar {
    child: ManagedChild,
    port: u16,
    secret: SessionSecret,
    output: Arc<Mutex<BoundedOutput>>,
}

#[derive(Default)]
struct BoundedOutput {
    bytes: Vec<u8>,
    truncated: bool,
}

impl BoundedOutput {
    fn append(&mut self, input: &[u8], secret: &str) {
        if self.bytes.len() >= MAX_CAPTURE_BYTES {
            self.truncated = true;
            return;
        }
        let decoded = String::from_utf8_lossy(input);
        let text = if secret.is_empty() {
            decoded.into_owned()
        } else {
            decoded.replace(secret, "[REDACTED]")
        };
        let remaining = MAX_CAPTURE_BYTES - self.bytes.len();
        let data = text.as_bytes();
        self.bytes.extend_from_slice(&data[..data.len().min(remaining)]);
        self.truncated |= data.len() > remaining;
    }

    fn safe_summary(&self) -> String {
        let mut value = String::from_utf8_lossy(&self.bytes).trim().to_owned();
        if value.len() > 2_000 {
            let mut boundary = 2_000;
            while !value.is_char_boundary(boundary) { boundary -= 1; }
            value.truncate(boundary);
        }
        if self.truncated {
            value.push_str(" … [output truncated]");
        }
        value
    }
}

pub struct OpenCodeSupervisor {
    config: OpenCodeConfig,
    running: Option<RunningSidecar>,
    last_failure: Option<String>,
}

impl OpenCodeSupervisor {
    pub fn new(config: OpenCodeConfig) -> Self {
        Self { config, running: None, last_failure: None }
    }

    /// Read-only installation detection. No executable is launched here.
    pub fn detect(&self) -> SidecarStatus {
        match self.config.validate() {
            Ok(_) => SidecarStatus {
                state: SidecarState::Stopped,
                installed: true,
                version_verified: false,
                pid: None,
                endpoint: None,
                message: None,
            },
            Err(error) => SidecarStatus {
                state: SidecarState::Stopped,
                installed: false,
                version_verified: false,
                pid: None,
                endpoint: None,
                message: Some(public_error(&error)),
            },
        }
    }

    pub fn start(&mut self) -> Result<SidecarStatus, SupervisorError> {
        let workspace = self.config.install_root.clone();
        self.start_for_workspace(&workspace)
    }

    /// Starts the pinned sidecar with its process working directory confined
    /// to the already-created lab worktree.
    pub fn start_for_workspace(&mut self, workspace: &Path) -> Result<SidecarStatus, SupervisorError> {
        self.start_for_workspace_config(workspace, &runtime_config(None, ""))
    }

    pub(crate) fn start_for_workspace_with_ollama(&mut self, workspace: &Path, model: &str, ollama_base: &str) -> Result<SidecarStatus, SupervisorError> {
        if model.is_empty() || model.len() > 200 || !model.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'/')) {
            return Err(SupervisorError::InvalidConfiguration("Ollama model name is invalid".into()));
        }
        if !(ollama_base.starts_with("http://") || ollama_base.starts_with("https://")) {
            return Err(SupervisorError::InvalidConfiguration("Ollama endpoint URL is invalid".into()));
        }
        let config = runtime_config(Some(model), ollama_base);
        self.start_for_workspace_config(workspace, &config)
    }

    fn start_for_workspace_config(&mut self, workspace: &Path, config_content: &str) -> Result<SidecarStatus, SupervisorError> {
        if self.running.is_some() {
            return Err(SupervisorError::AlreadyRunning("OpenCode is already running".into()));
        }
        let validated = self.config.validate()?;
        let workspace = fs::canonicalize(workspace).map_err(|_| {
            SupervisorError::InvalidConfiguration("lab workspace is unavailable".into())
        })?;
        if !workspace.is_dir() {
            return Err(SupervisorError::InvalidConfiguration("lab workspace is not a directory".into()));
        }
        verify_pinned_version(&validated.executable, &self.config.expected_version)?;
        let port = select_loopback_port()?;
        let secret = SessionSecret::generate()?;
        let output = Arc::new(Mutex::new(BoundedOutput::default()));

        let mut command = Command::new(&validated.executable);
        configure_environment(&mut command);
        command
            .arg("serve")
            .arg("--hostname")
            .arg("127.0.0.1")
            .arg("--port")
            .arg(port.to_string())
            .env("OPENCODE_SERVER_USERNAME", SIDECAR_USERNAME)
            .env("OPENCODE_SERVER_PASSWORD", secret.as_str())
            .env("OPENCODE_CONFIG_CONTENT", config_content)
            .env("OPENCODE_DISABLE_PROJECT_CONFIG", "1")
            .env("OPENCODE_PURE", "1")
            .env("OPENCODE_DISABLE_AUTOUPDATE", "1")
            .env("OPENCODE_DISABLE_MODELS_FETCH", "1")
            .current_dir(&workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_hidden_process(&mut command);

        let mut child = ManagedChild::spawn(&mut command)
            .map_err(|_| SupervisorError::StartFailed("could not start pinned OpenCode executable".into()))?;
        if let Some(stdout) = child.stdout.take() {
            drain_bounded(stdout, Arc::clone(&output), secret.as_str().to_owned());
        }
        if let Some(stderr) = child.stderr.take() {
            drain_bounded(stderr, Arc::clone(&output), secret.as_str().to_owned());
        }
        self.running = Some(RunningSidecar { child, port, secret, output });

        let deadline = Instant::now() + Duration::from_millis(self.config.start_timeout_ms);
        loop {
            if let Some(running) = self.running.as_mut() {
                if let Ok(Some(_)) = running.child.try_wait() {
                    let summary = running.output.lock().map(|o| o.safe_summary()).unwrap_or_default();
                    self.running = None;
                    self.last_failure = Some(summary);
                    return Err(SupervisorError::StartFailed(
                        "OpenCode exited before becoming healthy".into(),
                    ));
                }
            }
            if self.health_check().map(|h| h.healthy).unwrap_or(false) {
                return Ok(self.status());
            }
            if Instant::now() >= deadline {
                let _ = self.stop();
                return Err(SupervisorError::HealthCheckFailed(
                    "OpenCode did not become healthy before the timeout".into(),
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Returns connection material only to the native backend. It is never
    /// serialized or exposed as a Tauri command result.
    pub(crate) fn connection(&self) -> Result<(String, String, String), SupervisorError> {
        let running = self.running.as_ref().ok_or_else(|| {
            SupervisorError::HealthCheckFailed("OpenCode is not running".into())
        })?;
        Ok((
            format!("http://127.0.0.1:{}", running.port),
            SIDECAR_USERNAME.to_owned(),
            running.secret.as_str().to_owned(),
        ))
    }

    pub fn status(&mut self) -> SidecarStatus {
        let Some(running) = self.running.as_mut() else {
            return SidecarStatus {
                state: if self.last_failure.is_some() { SidecarState::Failed } else { SidecarState::Stopped },
                installed: self.config.validate().is_ok(),
                version_verified: false,
                pid: None,
                endpoint: None,
                message: self.last_failure.clone(),
            };
        };
        match running.child.try_wait() {
            Ok(Some(_)) => {
                let message = running.output.lock().map(|o| o.safe_summary()).unwrap_or_default();
                self.running = None;
                self.last_failure = Some(message.clone());
                SidecarStatus {
                    state: SidecarState::Exited,
                    installed: true,
                    version_verified: true,
                    pid: None,
                    endpoint: None,
                    message: Some(message),
                }
            }
            Ok(None) => SidecarStatus {
                state: SidecarState::Healthy,
                installed: true,
                version_verified: true,
                pid: Some(running.child.id()),
                endpoint: Some(format!("http://127.0.0.1:{}", running.port)),
                message: None,
            },
            Err(_) => SidecarStatus {
                state: SidecarState::Failed,
                installed: true,
                version_verified: true,
                pid: Some(running.child.id()),
                endpoint: None,
                message: Some("could not inspect OpenCode process".into()),
            },
        }
    }

    pub fn health_check(&self) -> Result<OpenCodeHealth, SupervisorError> {
        let running = self.running.as_ref().ok_or_else(|| {
            SupervisorError::HealthCheckFailed("OpenCode is not running".into())
        })?;
        health_request(running.port, &running.secret)
    }

    pub fn stop(&mut self) -> Result<SidecarStatus, SupervisorError> {
        let Some(mut running) = self.running.take() else {
            return Ok(self.status());
        };
        let already_exited = running
            .child
            .try_wait()
            .map_err(|_| SupervisorError::StopFailed("could not inspect OpenCode process".into()))?
            .is_some();
        if !already_exited {
            running.child.terminate().map_err(|_| {
                SupervisorError::StopFailed("could not terminate the OpenCode process".into())
            })?;
        }
        running.child.wait().map_err(|_| {
            SupervisorError::StopFailed("could not confirm OpenCode termination".into())
        })?;
        Ok(SidecarStatus {
            state: SidecarState::Stopped,
            installed: true,
            version_verified: true,
            pid: None,
            endpoint: None,
            message: None,
        })
    }
}

impl Drop for OpenCodeSupervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

pub(crate) fn verify_pinned_version(executable: &Path, expected: &str) -> Result<(), SupervisorError> {
    let mut command = Command::new(executable);
    configure_environment(&mut command);
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_hidden_process(&mut command);
    let mut child = ManagedChild::spawn(&mut command)
        .map_err(|_| SupervisorError::Unavailable("cannot query OpenCode version".into()))?;
    let capture = Arc::new(Mutex::new(BoundedOutput::default()));
    let mut drainers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        drainers.push(drain_bounded(stdout, Arc::clone(&capture), String::new()));
    }
    if let Some(stderr) = child.stderr.take() {
        drainers.push(drain_bounded(stderr, Arc::clone(&capture), String::new()));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Ok(None) => {
                let _ = child.terminate();
                let _ = child.wait();
                return Err(SupervisorError::Unavailable(
                    "OpenCode version check timed out".into(),
                ));
            }
            Err(_) => {
                return Err(SupervisorError::Unavailable(
                    "cannot complete OpenCode version check".into(),
                ))
            }
        }
    };
    // Descendants must not hold the version probe's output pipes open.
    let _ = child.terminate();
    let drain_deadline = Instant::now() + Duration::from_millis(500);
    while drainers.iter().any(|handle| !handle.is_finished()) {
        if Instant::now() >= drain_deadline {
            return Err(SupervisorError::Unavailable("OpenCode version output did not close".into()));
        }
        thread::sleep(Duration::from_millis(5));
    }
    for handle in drainers { let _ = handle.join(); }
    let version = capture
        .lock()
        .map(|value| value.safe_summary())
        .unwrap_or_default();
    let reported = version.split_whitespace().find(|part| {
        part.trim_start_matches('v') == expected
    });
    if !status.success() || reported.is_none() {
        return Err(SupervisorError::VersionMismatch(format!(
            "installed OpenCode does not match pinned version {expected}"
        )));
    }
    Ok(())
}

fn select_loopback_port() -> Result<u16, SupervisorError> {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| SupervisorError::StartFailed("cannot reserve a localhost port".into()))?;
    listener
        .local_addr()
        .map(|address| address.port())
        .map_err(|_| SupervisorError::StartFailed("cannot select a localhost port".into()))
}

fn health_request(port: u16, secret: &SessionSecret) -> Result<OpenCodeHealth, SupervisorError> {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let timeout = Duration::from_millis(800);
    let mut stream = TcpStream::connect_timeout(&address.into(), timeout)
        .map_err(|_| SupervisorError::HealthCheckFailed("OpenCode health endpoint is unavailable".into()))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let credentials = base64_encode(format!("{SIDECAR_USERNAME}:{}", secret.as_str()).as_bytes());
    let request = format!(
        "GET /global/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Basic {credentials}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())
        .map_err(|_| SupervisorError::HealthCheckFailed("health request failed".into()))?;
    let mut response = Vec::new();
    stream.take(MAX_HEALTH_BYTES as u64).read_to_end(&mut response)
        .map_err(|_| SupervisorError::HealthCheckFailed("invalid health response".into()))?;
    let text = String::from_utf8_lossy(&response);
    let status_code = text.lines().next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
    let version = serde_json::from_str::<serde_json::Value>(body).ok()
        .and_then(|value| value.get("version")?.as_str().map(str::to_owned));
    Ok(OpenCodeHealth { healthy: status_code == Some(200), status_code, version })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let value = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        output.push(TABLE[((value >> 18) & 63) as usize] as char);
        output.push(TABLE[((value >> 12) & 63) as usize] as char);
        output.push(if chunk.len() > 1 { TABLE[((value >> 6) & 63) as usize] as char } else { '=' });
        output.push(if chunk.len() > 2 { TABLE[(value & 63) as usize] as char } else { '=' });
    }
    output
}

fn drain_bounded(
    reader: impl Read + Send + 'static,
    output: Arc<Mutex<BoundedOutput>>,
    mut secret: String,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        capture_stream(reader, &output, &secret);
        // Best-effort removal of this thread's temporary credential copy.
        unsafe { secret.as_bytes_mut().fill(0) };
    })
}

fn capture_stream(mut reader: impl Read, output: &Mutex<BoundedOutput>, secret: &str) {
    let mut buffer = [0u8; 4096];
    let mut pending = Vec::new();
    loop {
        let size = match reader.read(&mut buffer) {
            Ok(size) => size,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => 0,
        };
        pending.extend_from_slice(&buffer[..size]);
        let mut safe = Vec::new();
        let mut consumed = 0;
        while consumed < pending.len() {
            let remaining = &pending[consumed..];
            // Retain a possible credential prefix across pipe-read boundaries.
            if size != 0 && !secret.is_empty() && remaining.len() < secret.len() {
                break;
            }
            if !secret.is_empty() && remaining.starts_with(secret.as_bytes()) {
                safe.extend_from_slice(b"[REDACTED]");
                consumed += secret.len();
            } else {
                safe.push(pending[consumed]);
                consumed += 1;
            }
        }
        if let Ok(mut capture) = output.lock() { capture.append(&safe, ""); }
        pending.drain(..consumed);
        if size == 0 { break; }
    }
    pending.fill(0);
    buffer.fill(0);
}

// Clear inherited credentials and runtime injection settings (NODE_OPTIONS,
// proxies, cloud keys, OPENCODE_*). Only OS directory locations are retained.
// This is environment hygiene, not a filesystem or restricted-token sandbox.
fn configure_environment(command: &mut Command) {
    command.env_clear();
    for name in ["SystemRoot", "WINDIR", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOME"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("PATH", PathBuf::from(root).join("System32"));
    }
    #[cfg(unix)]
    command.env("PATH", "/usr/bin:/bin");
}

// Own every spawned process, including the short-lived version probe. Early
// returns must not orphan it. Windows additionally owns the entire job tree.
struct ManagedChild {
    child: Child,
    #[cfg(windows)]
    job: opencode_job::Job,
}

impl ManagedChild {
    fn spawn(command: &mut Command) -> std::io::Result<Self> {
        #[cfg(windows)]
        {
            let (child, job) = opencode_job::spawn(command)?;
            Ok(Self { child, job })
        }
        #[cfg(not(windows))]
        {
            Ok(Self { child: command.spawn()? })
        }
    }

    fn terminate(&mut self) -> std::io::Result<()> {
        #[cfg(windows)]
        { self.job.terminate() }
        #[cfg(not(windows))]
        { self.child.kill() }
    }
}

impl Deref for ManagedChild {
    type Target = Child;
    fn deref(&self) -> &Child { &self.child }
}

impl DerefMut for ManagedChild {
    fn deref_mut(&mut self) -> &mut Child { &mut self.child }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // Terminate the job even when the direct process has already exited.
        let _ = self.terminate();
        let _ = self.child.wait();
    }
}

#[cfg(windows)]
fn configure_hidden_process(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    // Job assignment must happen before any sidecar code can run.
    command.creation_flags(0x0800_0000 | 0x0000_0004); // NO_WINDOW | SUSPENDED
}

#[cfg(not(windows))]
fn configure_hidden_process(_command: &mut Command) {}

fn public_error(error: &SupervisorError) -> String {
    match error {
        SupervisorError::InvalidConfiguration(message)
        | SupervisorError::InvalidExecutable(message)
        | SupervisorError::VersionMismatch(message)
        | SupervisorError::Unavailable(message)
        | SupervisorError::AlreadyRunning(message)
        | SupervisorError::StartFailed(message)
        | SupervisorError::HealthCheckFailed(message)
        | SupervisorError::StopFailed(message) => message.clone(),
        SupervisorError::EntropyUnavailable => "secure operating-system randomness is unavailable".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_configuration_removes_credentials_and_injection_options() {
        let mut command = Command::new("unused");
        for name in ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AZURE_CLIENT_SECRET", "NODE_OPTIONS", "OPENCODE_CONFIG", "HTTP_PROXY"] {
            command.env(name, "sensitive-test-value");
        }
        configure_environment(&mut command);
        let environment: Vec<_> = command.get_envs().collect();
        for forbidden in ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AZURE_CLIENT_SECRET", "NODE_OPTIONS", "OPENCODE_CONFIG", "HTTP_PROXY"] {
            assert!(!environment.iter().any(|(key, _)| *key == forbidden));
        }
        assert!(environment.iter().all(|(key, _)| ["SystemRoot", "WINDIR", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOME", "PATH"].iter().any(|allowed| *key == *allowed)));
    }

    #[test]
    fn environment_probe_helper() {
        match std::env::var("DAW_ENV_PROBE").as_deref() {
            Ok("outer") => {
                assert!(std::env::var_os("DAW_TEST_INHERITED_SECRET").is_some());
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.args(["--exact", "opencode_supervisor::tests::environment_probe_helper"]);
                configure_environment(&mut command);
                command.env("DAW_ENV_PROBE", "inner");
                assert!(command.status().unwrap().success());
            }
            Ok("inner") => {
                assert!(std::env::var_os("DAW_TEST_INHERITED_SECRET").is_none());
                assert!(std::env::var_os("NODE_OPTIONS").is_none());
            }
            _ => {}
        }
    }

    #[test]
    fn child_does_not_inherit_parent_credentials() {
        // Inject into an isolated helper, never mutate the test runner's global
        // environment while its other tests are running in parallel.
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "opencode_supervisor::tests::environment_probe_helper"])
            .env("DAW_ENV_PROBE", "outer")
            .env("DAW_TEST_INHERITED_SECRET", "fake-test-credential")
            .env("NODE_OPTIONS", "--inspect")
            .status().unwrap();
        assert!(status.success());
    }

    #[test]
    fn stream_redacts_a_credential_split_between_pipe_reads() {
        let secret = "sensitive-session-password";
        let input = format!("{}{}done", "x".repeat(4090), secret);
        let output = Mutex::new(BoundedOutput::default());
        capture_stream(std::io::Cursor::new(input), &output, secret);
        let captured = output.lock().unwrap();
        assert_eq!(String::from_utf8_lossy(&captured.bytes), format!("{}[REDACTED]done", "x".repeat(4090)));
    }

    #[test]
    fn summary_truncation_handles_multibyte_utf8() {
        let mut output = BoundedOutput::default();
        output.append(format!("a{}", "€".repeat(800)).as_bytes(), "");
        assert!(output.safe_summary().len() <= 2_000);
    }

    #[test]
    fn rejects_floating_or_unsafe_version_pins() {
        assert!(validate_version_pin("1.2.3").is_ok());
        assert!(validate_version_pin("1.2.3-beta.1").is_ok());
        assert!(validate_version_pin("latest").is_err());
        assert!(validate_version_pin("1.2.3 && calc").is_err());
        assert!(validate_version_pin("").is_err());
    }

    #[test]
    fn session_secret_is_random_and_redacted_in_debug() {
        let first = SessionSecret::generate().expect("OS entropy");
        let second = SessionSecret::generate().expect("OS entropy");
        assert_eq!(first.as_str().len(), 64);
        assert_ne!(first.as_str(), second.as_str());
        assert_eq!(format!("{first:?}"), "SessionSecret([REDACTED])");
    }

    #[test]
    fn captured_output_is_limited_and_redacts_secrets() {
        let mut output = BoundedOutput::default();
        output.append(b"token=very-secret", "very-secret");
        assert_eq!(output.safe_summary(), "token=[REDACTED]");
        output.append(&vec![b'x'; MAX_CAPTURE_BYTES + 1], "absent");
        assert!(output.bytes.len() <= MAX_CAPTURE_BYTES);
        assert!(output.truncated);
    }

    #[test]
    fn base64_encoding_matches_basic_auth_examples() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(b"a:b"), "YTpi");
    }

    #[test]
    fn runtime_config_is_fail_closed_and_uses_official_ollama_shape() {
        let config: serde_json::Value =
            serde_json::from_str(&runtime_config(Some("qwen3:8b"), "http://127.0.0.1:11434")).unwrap();
        assert_eq!(config["permission"]["*"], "deny");
        assert_eq!(config["permission"]["bash"], "deny");
        assert_eq!(config["permission"]["edit"], "allow");
        assert_eq!(config["provider"]["ollama"]["npm"], "@ai-sdk/openai-compatible");
        assert_eq!(
            config["provider"]["ollama"]["options"]["baseURL"],
            "http://127.0.0.1:11434/v1"
        );
        assert_eq!(
            config["provider"]["ollama"]["models"]["qwen3:8b"]["name"],
            "qwen3:8b"
        );
    }

    #[test]
    fn runtime_config_follows_the_selected_ollama_endpoint() {
        // Wird ein Knoten gewählt, zeigt der Developer-Agent dorthin – nicht mehr
        // fest auf die Loopback-URL. Der angehängte /v1 bleibt erhalten, ein
        // doppelter Schrägstrich wird vermieden.
        let node: serde_json::Value =
            serde_json::from_str(&runtime_config(Some("qwen3:8b"), "http://192.168.1.156:11434")).unwrap();
        assert_eq!(
            node["provider"]["ollama"]["options"]["baseURL"],
            "http://192.168.1.156:11434/v1"
        );
        let trailing: serde_json::Value =
            serde_json::from_str(&runtime_config(Some("qwen3:8b"), "http://mini:11434/")).unwrap();
        assert_eq!(
            trailing["provider"]["ollama"]["options"]["baseURL"],
            "http://mini:11434/v1"
        );
    }

    #[test]
    fn stopped_supervisor_reports_no_endpoint() {
        let supervisor = OpenCodeSupervisor::new(OpenCodeConfig {
            install_root: PathBuf::from("definitely-missing-opencode"),
            executable: PathBuf::from("definitely-missing-opencode/opencode"),
            expected_version: "1.0.0".into(),
            start_timeout_ms: 1_000,
        });
        let status = supervisor.detect();
        assert!(!status.installed);
        assert_eq!(status.state, SidecarState::Stopped);
        assert!(status.endpoint.is_none());
    }
}

//! Managed lifecycle for the bundled, offline Ollama runtime.
//!
//! The application ships its own `ollama` runtime (binary + runner libraries)
//! and a small pre-seeded model so local AI works without the user installing
//! anything. This module starts that bundled runtime as a contained child
//! process (on Windows inside the same kill-on-close job used for the OpenCode
//! sidecar), points it at an application-owned models directory, and never
//! downloads or auto-updates anything at runtime. If an Ollama server is already
//! listening on the loopback endpoint it is reused instead of starting a second.

use serde::Serialize;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Fixed loopback endpoint the frontend and `ollama_chat` already expect.
pub const OLLAMA_HOST: &str = "127.0.0.1:11434";
const OLLAMA_PORT: u16 = 11434;
/// Small model that still runs on weak hardware; seeded into the bundle.
pub const DEFAULT_MODEL: &str = "gemma3:1b";

fn valid_model(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/'))
}

#[derive(Debug, Clone, Serialize)]
pub struct OllamaStatus {
    /// A usable local runtime exists (bundled binary present or a server is up).
    pub available: bool,
    /// The loopback server currently answers health checks.
    pub running: bool,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OllamaConfig {
    /// Bundled `ollama` executable (resolved next to the app or in resources).
    pub executable: PathBuf,
    /// Writable, application-owned models directory (survives restarts).
    pub models_dir: PathBuf,
    /// Read-only bundled models tree copied into `models_dir` on first start.
    pub seed_models: Option<PathBuf>,
    pub model: String,
    pub start_timeout_ms: u64,
}

/// Owns the spawned process tree. On Windows the kill-on-close job terminates
/// `ollama serve` together with every model runner it launches.
struct ManagedChild {
    child: Child,
    #[cfg(windows)]
    job: crate::opencode_supervisor::opencode_job::Job,
}

impl ManagedChild {
    fn spawn(command: &mut Command) -> std::io::Result<Self> {
        #[cfg(windows)]
        {
            let (child, job) = crate::opencode_supervisor::opencode_job::spawn(command)?;
            Ok(Self { child, job })
        }
        #[cfg(not(windows))]
        {
            Ok(Self { child: command.spawn()? })
        }
    }

    fn terminate(&mut self) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            self.job.terminate()
        }
        #[cfg(not(windows))]
        {
            self.child.kill()
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        let _ = self.terminate();
        let _ = self.child.wait();
    }
}

pub struct OllamaSupervisor {
    config: OllamaConfig,
    running: Option<ManagedChild>,
    last_error: Option<String>,
}

impl OllamaSupervisor {
    pub fn new(config: OllamaConfig) -> Self {
        Self { config, running: None, last_error: None }
    }

    /// Ensures a local Ollama server answers on the loopback endpoint, starting
    /// the bundled runtime if nothing is listening yet. Reuses an existing
    /// server (ours or one the user already runs) without starting a second.
    pub fn ensure_ready(&mut self) -> Result<OllamaStatus, String> {
        if health_ok() {
            return Ok(self.status());
        }
        self.start()?;
        Ok(self.status())
    }

    fn start(&mut self) -> Result<(), String> {
        // Replace a dead instance before starting a fresh one.
        if let Some(mut existing) = self.running.take() {
            let _ = existing.terminate();
            let _ = existing.child.wait();
        }

        let executable = fs::canonicalize(&self.config.executable).map_err(|_| {
            "Die mitgelieferte Ollama-Laufzeit wurde nicht gefunden.".to_string()
        })?;
        let is_ollama = executable
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("ollama.exe") || n.eq_ignore_ascii_case("ollama"))
            .unwrap_or(false);
        if !executable.is_file() || !is_ollama {
            return Err("Die mitgelieferte Ollama-Laufzeit ist ungültig.".into());
        }
        if !valid_model(&self.config.model) {
            return Err("Der Name des lokalen Modells ist ungültig.".into());
        }

        fs::create_dir_all(&self.config.models_dir)
            .map_err(|_| "Das lokale Modellverzeichnis konnte nicht angelegt werden.".to_string())?;
        self.seed_models();

        let mut command = Command::new(&executable);
        configure_environment(&mut command);
        command
            .arg("serve")
            .env("OLLAMA_HOST", OLLAMA_HOST)
            .env("OLLAMA_MODELS", &self.config.models_dir)
            // Never prune the seeded blobs; never phone home for updates.
            .env("OLLAMA_NOPRUNE", "1")
            .env("OLLAMA_KEEP_ALIVE", "30m")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_hidden_process(&mut command);

        let child = ManagedChild::spawn(&mut command)
            .map_err(|_| "Die lokale Ollama-Laufzeit konnte nicht gestartet werden.".to_string())?;
        self.running = Some(child);

        let deadline = Instant::now() + Duration::from_millis(self.config.start_timeout_ms.clamp(1_000, 120_000));
        loop {
            if let Some(running) = self.running.as_mut() {
                if let Ok(Some(_)) = running.child.try_wait() {
                    self.running = None;
                    self.last_error = Some("Die lokale Ollama-Laufzeit wurde sofort beendet.".into());
                    return Err(self.last_error.clone().unwrap());
                }
            }
            if health_ok() {
                self.last_error = None;
                return Ok(());
            }
            if Instant::now() >= deadline {
                let _ = self.stop();
                self.last_error = Some("Die lokale Ollama-Laufzeit wurde nicht rechtzeitig bereit.".into());
                return Err(self.last_error.clone().unwrap());
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    /// Copies the bundled model tree into the writable models directory the very
    /// first time (no manifests present yet), so the model is usable offline.
    fn seed_models(&self) {
        let Some(seed) = self.config.seed_models.as_ref() else { return };
        if !seed.is_dir() {
            return;
        }
        let manifests = self.config.models_dir.join("manifests");
        let already_seeded = fs::read_dir(&manifests).map(|mut d| d.next().is_some()).unwrap_or(false);
        if already_seeded {
            return;
        }
        let _ = copy_dir_all(seed, &self.config.models_dir);
    }

    pub fn stop(&mut self) -> Result<(), String> {
        if let Some(mut running) = self.running.take() {
            let _ = running.terminate();
            let _ = running.child.wait();
        }
        Ok(())
    }

    pub fn status(&self) -> OllamaStatus {
        let running = health_ok();
        let installed = self.config.executable.is_file();
        let model = if running || installed { Some(self.config.model.clone()) } else { None };
        OllamaStatus {
            available: running || installed,
            running,
            endpoint: running.then(|| format!("http://{OLLAMA_HOST}")),
            model,
            message: if running { None } else { self.last_error.clone() },
        }
    }
}

impl Drop for OllamaSupervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Loopback health probe against Ollama's `/api/version`. Dependency-free so it
/// can run from the synchronous supervisor without the async HTTP client.
pub fn health_ok() -> bool {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, OLLAMA_PORT);
    let timeout = Duration::from_millis(700);
    let Ok(mut stream) = TcpStream::connect_timeout(&address.into(), timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let request = format!(
        "GET /api/version HTTP/1.1\r\nHost: {OLLAMA_HOST}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut response = Vec::new();
    if stream.take(4096).read_to_end(&mut response).is_err() {
        return false;
    }
    let text = String::from_utf8_lossy(&response);
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .map(|code| code == "200")
        .unwrap_or(false)
}

/// Loopback GET returning the raw HTTP response text (headers + body), or None
/// when Ollama cannot be reached. Dependency-free, like `health_ok`, so callers
/// outside the async runtime can use it.
fn raw_get(path: &str, max_bytes: u64) -> Option<String> {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, OLLAMA_PORT);
    let timeout = Duration::from_millis(1500);
    let mut stream = TcpStream::connect_timeout(&address.into(), timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {OLLAMA_HOST}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = Vec::new();
    stream.take(max_bytes).read_to_end(&mut response).ok()?;
    Some(String::from_utf8_lossy(&response).into_owned())
}

/// Installed model tags, read from `/api/tags` over the loopback endpoint.
/// Synchronous and dependency-free so the agent service can list models without
/// the async HTTP client or an `ollama` binary on PATH (the bundled runtime is
/// not on PATH). Returns an empty list when Ollama is unreachable.
pub fn list_models() -> Vec<String> {
    let Some(text) = raw_get("/api/tags", 65_536) else {
        return Vec::new();
    };
    // Ollama returns {"models":[{"name":"gemma3:1b",...},...]}. The only "name"
    // keys in that payload are model tags, so scan for them directly instead of
    // pulling a JSON parser into this dependency-free path.
    let mut models = Vec::new();
    for fragment in text.split("\"name\":\"").skip(1) {
        if let Some(end) = fragment.find('"') {
            let name = &fragment[..end];
            if !name.is_empty() && !models.iter().any(|existing| existing == name) {
                models.push(name.to_owned());
            }
        }
    }
    models
}

/// Pick a usable model, preferring the bundled [`DEFAULT_MODEL`] when present.
pub fn pick_model() -> Option<String> {
    let models = list_models();
    if models.iter().any(|model| model == DEFAULT_MODEL) {
        return Some(DEFAULT_MODEL.to_owned());
    }
    models.into_iter().next()
}

fn copy_dir_all(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_all(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

// Start Ollama with a minimal, hygienic environment: no inherited cloud keys or
// injection options, only the OS directories it needs plus the explicit
// OLLAMA_* settings. The runtime finds its runner libraries next to its own
// executable, so no extra PATH entry is required.
fn configure_environment(command: &mut Command) {
    command.env_clear();
    for name in [
        "SystemRoot", "WINDIR", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOME",
        "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
    ] {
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

#[cfg(windows)]
fn configure_hidden_process(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    command.creation_flags(0x0800_0000 | 0x0000_0004); // NO_WINDOW | SUSPENDED
}

#[cfg(not(windows))]
fn configure_hidden_process(_command: &mut Command) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_safe_model_names_and_rejects_the_rest() {
        assert!(valid_model("gemma3:1b"));
        assert!(valid_model("qwen2.5:1.5b"));
        assert!(valid_model("library/llama3.2:1b"));
        assert!(!valid_model(""));
        assert!(!valid_model("evil; rm -rf /"));
        assert!(!valid_model(&"x".repeat(201)));
    }

    #[test]
    fn status_reports_unavailable_without_a_bundled_runtime() {
        let supervisor = OllamaSupervisor::new(OllamaConfig {
            executable: PathBuf::from("definitely-missing/ollama.exe"),
            models_dir: std::env::temp_dir().join("daw-ollama-missing-models"),
            seed_models: None,
            model: DEFAULT_MODEL.into(),
            start_timeout_ms: 1_000,
        });
        let status = supervisor.status();
        // Without a running server and without a bundled binary it is unavailable.
        if !health_ok() {
            assert!(!status.available);
            assert!(!status.running);
            assert!(status.endpoint.is_none());
        }
    }

    #[test]
    fn start_fails_closed_when_runtime_is_missing() {
        let mut supervisor = OllamaSupervisor::new(OllamaConfig {
            executable: PathBuf::from("definitely-missing/ollama.exe"),
            models_dir: std::env::temp_dir().join("daw-ollama-missing-models-2"),
            seed_models: None,
            model: DEFAULT_MODEL.into(),
            start_timeout_ms: 1_000,
        });
        if !health_ok() {
            assert!(supervisor.start().is_err());
        }
    }
}

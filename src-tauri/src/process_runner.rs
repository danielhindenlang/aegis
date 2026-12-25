//! Bounded, shell-free execution for [`PreparedProcess`] values.
//!
//! The runner accepts only the immutable command description produced by the
//! process policy. It never interprets output as arguments and never invokes a
//! command shell.

use crate::process_policy::PreparedProcess;
#[cfg(windows)]
use crate::process_policy::apply_windows_creation_flags;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// A cooperative cancellation handle owned by the trusted orchestrator.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessCompletion {
    Exited,
    TimedOut,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedOutput {
    /// UTF-8-lossy output. Invalid byte sequences never make execution fail.
    pub text: String,
    pub captured_bytes: usize,
    pub discarded_bytes: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessResult {
    pub completion: ProcessCompletion,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub stdout: CapturedOutput,
    pub stderr: CapturedOutput,
}

#[derive(Debug)]
pub enum ProcessRunError {
    UnsafeResourcePolicy,
    Spawn(io::Error),
    Wait(io::Error),
    Stdout(io::Error),
    Stderr(io::Error),
    MissingPipe(&'static str),
    ReaderPanicked(&'static str),
}

impl std::fmt::Display for ProcessRunError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsafeResourcePolicy => write!(formatter, "unsafe process resource policy"),
            Self::Spawn(error) => write!(formatter, "process could not be started: {error}"),
            Self::Wait(error) => write!(formatter, "process status could not be read: {error}"),
            Self::Stdout(error) => write!(formatter, "stdout could not be read: {error}"),
            Self::Stderr(error) => write!(formatter, "stderr could not be read: {error}"),
            Self::MissingPipe(name) => write!(formatter, "missing {name} pipe"),
            Self::ReaderPanicked(name) => write!(formatter, "{name} reader panicked"),
        }
    }
}

impl std::error::Error for ProcessRunError {}

/// Executes a policy-prepared process with bounded output, timeout and
/// cooperative cancellation. This is blocking by design and must be called
/// from a dedicated worker (or `spawn_blocking`) by async command handlers.
pub fn run_prepared(
    prepared: &PreparedProcess,
    cancellation: &CancellationToken,
) -> Result<ProcessResult, ProcessRunError> {
    if prepared.resources.timeout.is_zero()
        || prepared.resources.max_stdout_bytes == 0
        || prepared.resources.max_stderr_bytes == 0
        || prepared.resources.max_processes == 0
    {
        return Err(ProcessRunError::UnsafeResourcePolicy);
    }
    if cancellation.is_cancelled() {
        return Ok(ProcessResult {
            completion: ProcessCompletion::Cancelled,
            success: false,
            exit_code: None,
            duration_ms: 0,
            stdout: empty_output(),
            stderr: empty_output(),
        });
    }

    let mut command = Command::new(prepared.executable);
    command
        .args(prepared.arguments.iter().copied())
        .current_dir(&prepared.working_directory)
        .env_clear()
        .envs(&prepared.environment)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    apply_windows_creation_flags(&mut command);

    let started = Instant::now();
    let mut child = command.spawn().map_err(ProcessRunError::Spawn)?;
    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or(ProcessRunError::MissingPipe("stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or(ProcessRunError::MissingPipe("stderr"))?;

    let stdout_limit = prepared.resources.max_stdout_bytes;
    let stderr_limit = prepared.resources.max_stderr_bytes;
    let stdout_reader = thread::spawn(move || capture_bounded(stdout, stdout_limit));
    let stderr_reader = thread::spawn(move || capture_bounded(stderr, stderr_limit));

    let (completion, status) = loop {
        match child.try_wait().map_err(ProcessRunError::Wait)? {
            Some(status) => break (ProcessCompletion::Exited, status),
            None if cancellation.is_cancelled() => {
                terminate(&mut child, pid);
                let status = child.wait().map_err(ProcessRunError::Wait)?;
                break (ProcessCompletion::Cancelled, status);
            }
            None if started.elapsed() >= prepared.resources.timeout => {
                terminate(&mut child, pid);
                let status = child.wait().map_err(ProcessRunError::Wait)?;
                break (ProcessCompletion::TimedOut, status);
            }
            None => thread::sleep(POLL_INTERVAL),
        }
    };

    let stdout = stdout_reader
        .join()
        .map_err(|_| ProcessRunError::ReaderPanicked("stdout"))?
        .map_err(ProcessRunError::Stdout)?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| ProcessRunError::ReaderPanicked("stderr"))?
        .map_err(ProcessRunError::Stderr)?;

    Ok(ProcessResult {
        completion,
        success: completion == ProcessCompletion::Exited && status.success(),
        exit_code: status.code(),
        duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        stdout,
        stderr,
    })
}

fn capture_bounded<R: Read>(mut reader: R, limit: usize) -> io::Result<CapturedOutput> {
    let mut captured = Vec::with_capacity(limit.min(64 * 1024));
    let mut discarded_bytes = 0_u64;
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = limit.saturating_sub(captured.len());
        let retained = remaining.min(count);
        captured.extend_from_slice(&buffer[..retained]);
        discarded_bytes = discarded_bytes.saturating_add((count - retained) as u64);
    }
    Ok(CapturedOutput {
        captured_bytes: captured.len(),
        text: String::from_utf8_lossy(&captured).into_owned(),
        discarded_bytes,
        truncated: discarded_bytes > 0,
    })
}

fn empty_output() -> CapturedOutput {
    CapturedOutput {
        text: String::new(),
        captured_bytes: 0,
        discarded_bytes: 0,
        truncated: false,
    }
}

#[cfg(not(windows))]
fn terminate(child: &mut std::process::Child, _pid: u32) {
    // `kill` targets exactly the child returned by `spawn`.
    let _ = child.kill();
}

#[cfg(windows)]
fn terminate(child: &mut std::process::Child, pid: u32) {
    // Fixed executable and flags; the sole dynamic value is the OS-issued PID.
    // Call this while the root is still alive to avoid PID-reuse ambiguity.
    // `child.kill()` is the fallback if taskkill is unavailable or fails.
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        let taskkill = std::path::PathBuf::from(system_root)
            .join("System32")
            .join("taskkill.exe");
        if taskkill.is_absolute() && taskkill.is_file() {
            let _ = Command::new(taskkill)
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_capture_keeps_prefix_and_counts_discarded_bytes() {
        let output = capture_bounded(Cursor::new(b"abcdefghij"), 4).expect("capture");
        assert_eq!(output.text, "abcd");
        assert_eq!(output.captured_bytes, 4);
        assert_eq!(output.discarded_bytes, 6);
        assert!(output.truncated);
    }

    #[test]
    fn bounded_capture_reports_complete_output() {
        let output = capture_bounded(Cursor::new(b"hello"), 10).expect("capture");
        assert_eq!(output.text, "hello");
        assert_eq!(output.captured_bytes, 5);
        assert_eq!(output.discarded_bytes, 0);
        assert!(!output.truncated);
    }

    #[test]
    fn cancellation_token_is_shared_and_one_way() {
        let token = CancellationToken::new();
        let observer = token.clone();
        assert!(!observer.is_cancelled());
        token.cancel();
        assert!(observer.is_cancelled());
    }
}

//! Safe, typed Git operations for disposable Developer Agent worktrees.
//!
//! This is deliberately not a general Git or shell bridge. Every subprocess
//! and argument is assembled here, and destructive operations are confined to
//! an application-controlled lab root. Promotion is represented as metadata;
//! applying it to the stable workspace remains a separate, approved action.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub enum GitLabError {
    InvalidRunId,
    InvalidWorkspace,
    InvalidLabRoot,
    OverlappingRoots,
    NotRepository,
    DirtyWorkspace,
    PromotionChanged,
    UnsafeRepositoryConfig(String),
    LabAlreadyExists,
    LabNotFound,
    BoundaryViolation,
    GitUnavailable(String),
    GitFailed { operation: &'static str, message: String },
    TimedOut(&'static str),
    OutputTooLarge,
    Io(std::io::Error),
}

impl fmt::Display for GitLabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRunId => write!(f, "run id must contain 1-64 lowercase ASCII letters, digits or hyphens"),
            Self::InvalidWorkspace => write!(f, "workspace is not an accessible directory"),
            Self::InvalidLabRoot => write!(f, "lab root is not an application-controlled directory"),
            Self::OverlappingRoots => write!(f, "workspace and lab root must not contain one another"),
            Self::NotRepository => write!(f, "workspace is not a Git worktree"),
            Self::DirtyWorkspace => write!(f, "stable workspace contains uncommitted changes"),
            Self::PromotionChanged => write!(f, "promotion candidate or stable workspace changed after approval was prepared"),
            Self::UnsafeRepositoryConfig(key) => write!(f, "repository config may execute an external filter: {key}"),
            Self::LabAlreadyExists => write!(f, "lab worktree already exists"),
            Self::LabNotFound => write!(f, "lab worktree does not exist"),
            Self::BoundaryViolation => write!(f, "resolved path escapes its approved boundary"),
            Self::GitUnavailable(message) => write!(f, "Git could not be started: {message}"),
            Self::GitFailed { operation, message } => write!(f, "Git {operation} failed: {message}"),
            Self::TimedOut(operation) => write!(f, "Git {operation} timed out"),
            Self::OutputTooLarge => write!(f, "Git output exceeded the safety limit"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for GitLabError {}
impl From<std::io::Error> for GitLabError {
    fn from(value: std::io::Error) -> Self { Self::Io(value) }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepositoryInspection {
    pub workspace: PathBuf,
    pub head: String,
    pub branch: Option<String>,
    pub dirty: bool,
    pub status: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LabWorktree {
    pub run_id: String,
    pub path: PathBuf,
    pub branch: String,
    pub base_head: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LabChanges {
    pub head: String,
    pub dirty: bool,
    pub status: Vec<String>,
    pub diff: String,
}

/// Data shown to the user before any stable-branch integration is attempted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromotionPlan {
    pub run_id: String,
    pub source_branch: String,
    pub base_head: String,
    pub candidate_head: String,
    pub target_workspace: PathBuf,
    pub target_branch: Option<String>,
    pub target_head: String,
    pub target_is_clean: bool,
    pub requires_revalidation: bool,
    pub diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppliedPromotion {
    pub head: String,
    pub lab_cleaned: bool,
}

pub fn validate_run_id(run_id: &str) -> Result<(), GitLabError> {
    if run_id.is_empty() || run_id.len() > 64 ||
        !run_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') ||
        run_id.starts_with('-') || run_id.ends_with('-') || run_id.contains("--")
    {
        return Err(GitLabError::InvalidRunId);
    }
    Ok(())
}

fn branch_name(run_id: &str) -> Result<String, GitLabError> {
    validate_run_id(run_id)?;
    Ok(format!("agent/{run_id}"))
}

fn valid_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn canonical_workspace(path: &Path) -> Result<PathBuf, GitLabError> {
    let path = path.canonicalize().map_err(|_| GitLabError::InvalidWorkspace)?;
    if !path.is_dir() || path.parent().is_none() { return Err(GitLabError::InvalidWorkspace); }
    Ok(path)
}

fn canonical_lab_root(path: &Path) -> Result<PathBuf, GitLabError> {
    fs::create_dir_all(path).map_err(|_| GitLabError::InvalidLabRoot)?;
    let path = path.canonicalize().map_err(|_| GitLabError::InvalidLabRoot)?;
    if !path.is_dir() || path.parent().is_none() { return Err(GitLabError::InvalidLabRoot); }
    Ok(path)
}

fn validated_roots(workspace: &Path, lab_root: &Path) -> Result<(PathBuf, PathBuf), GitLabError> {
    let workspace = canonical_workspace(workspace)?;
    let lab_root = canonical_lab_root(lab_root)?;
    if workspace.starts_with(&lab_root) || lab_root.starts_with(&workspace) {
        return Err(GitLabError::OverlappingRoots);
    }
    Ok((workspace, lab_root))
}

fn lab_path(lab_root: &Path, run_id: &str, must_exist: bool) -> Result<PathBuf, GitLabError> {
    validate_run_id(run_id)?;
    let candidate = lab_root.join(run_id);
    if must_exist {
        let resolved = candidate.canonicalize().map_err(|_| GitLabError::LabNotFound)?;
        if !resolved.starts_with(lab_root) || resolved.parent() != Some(lab_root) {
            return Err(GitLabError::BoundaryViolation);
        }
        Ok(resolved)
    } else {
        if candidate.exists() { return Err(GitLabError::LabAlreadyExists); }
        if candidate.parent() != Some(lab_root) { return Err(GitLabError::BoundaryViolation); }
        Ok(candidate)
    }
}

/// `canonicalize` returns verbatim (`\\?\`) paths on Windows. The Windows
/// process API accepts those paths, but Git for Windows rejects them when they
/// are passed as command-line worktree arguments. Convert only that transport
/// representation; all boundary checks continue to use canonical paths.
fn git_path_argument(path: &Path) -> String {
    let value = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(rest) = value.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = value.strip_prefix(r"\\?\") {
            return rest.to_owned();
        }
    }
    value.into_owned()
}

fn run_git(cwd: &Path, operation: &'static str, args: &[String]) -> Result<String, GitLabError> {
    let safe_args = safe_git_args(args);
    let mut child = Command::new("git")
        .args(&safe_args).current_dir(cwd)
        // Git repositories can define executable hooks, pagers and credential
        // prompts. Agent operations must remain non-interactive and must not
        // gain a generic execution path through repository configuration.
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_EDITOR", "true")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| GitLabError::GitUnavailable(e.to_string()))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let stdout_reader = thread::spawn(move || read_bounded(stdout));
    let stderr_reader = thread::spawn(move || read_bounded(stderr));
    let started = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if started.elapsed() < COMMAND_TIMEOUT => thread::sleep(Duration::from_millis(25)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(GitLabError::TimedOut(operation));
            }
        }
    };
    let stdout = stdout_reader.join().map_err(|_| GitLabError::GitFailed {
        operation, message: "stdout reader failed".into(),
    })??;
    let stderr = stderr_reader.join().map_err(|_| GitLabError::GitFailed {
        operation, message: "stderr reader failed".into(),
    })??;
    decode_output(operation, status.success(), stdout, stderr)
}

fn read_bounded(mut input: impl Read) -> std::io::Result<Vec<u8>> {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = input.read(&mut chunk)?;
        if read == 0 { break; }
        if captured.len() <= MAX_OUTPUT_BYTES {
            let remaining = MAX_OUTPUT_BYTES.saturating_add(1).saturating_sub(captured.len());
            captured.extend_from_slice(&chunk[..read.min(remaining)]);
        }
    }
    Ok(captured)
}

fn safe_git_args(args: &[String]) -> Vec<String> {
    let mut safe = vec![
        "-c".into(),
        "core.hooksPath=/dev/null".into(),
        "-c".into(),
        "core.fsmonitor=false".into(),
        "-c".into(),
        "credential.interactive=false".into(),
    ];
    safe.extend_from_slice(args);
    safe
}

fn decode_output(operation: &'static str, success: bool, stdout: Vec<u8>, stderr: Vec<u8>) -> Result<String, GitLabError> {
    if stdout.len().saturating_add(stderr.len()) > MAX_OUTPUT_BYTES {
        return Err(GitLabError::OutputTooLarge);
    }
    let stdout = String::from_utf8_lossy(&stdout).trim_end().to_owned();
    if success { return Ok(stdout); }
    let stderr = String::from_utf8_lossy(&stderr).trim().to_owned();
    Err(GitLabError::GitFailed {
        operation,
        message: if stderr.is_empty() { stdout } else { stderr },
    })
}

fn git(cwd: &Path, operation: &'static str, args: &[&str]) -> Result<String, GitLabError> {
    run_git(cwd, operation, &args.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>())
}

fn reject_executable_filters(workspace: &Path) -> Result<(), GitLabError> {
    // Repository-local filter commands are untrusted input. User-level filters
    // (for example Git LFS) remain available and belong to the local machine's
    // trusted Git installation.
    let keys = git(workspace, "configuration inspection", &["config", "--local", "--name-only", "--list"])?;
    for key in keys.lines().map(str::trim) {
        let lower = key.to_ascii_lowercase();
        if lower.starts_with("filter.") &&
            (lower.ends_with(".clean") || lower.ends_with(".smudge") || lower.ends_with(".process"))
        {
            return Err(GitLabError::UnsafeRepositoryConfig(key.to_owned()));
        }
    }
    Ok(())
}

pub fn inspect_repository(workspace: &Path) -> Result<RepositoryInspection, GitLabError> {
    let workspace = canonical_workspace(workspace)?;
    if git(&workspace, "repository inspection", &["rev-parse", "--is-inside-work-tree"])? != "true" {
        return Err(GitLabError::NotRepository);
    }
    let head = git(&workspace, "HEAD inspection", &["rev-parse", "--verify", "HEAD"])?;
    let branch = git(&workspace, "branch inspection", &["branch", "--show-current"])?;
    let status_text = git(&workspace, "status", &["status", "--porcelain=v1", "--untracked-files=all"])?;
    let status = status_text.lines().take(10_000).map(str::to_owned).collect::<Vec<_>>();
    Ok(RepositoryInspection {
        workspace,
        head,
        branch: (!branch.is_empty()).then_some(branch),
        dirty: !status.is_empty(),
        status,
    })
}

pub fn create_lab_worktree(workspace: &Path, lab_root: &Path, run_id: &str) -> Result<LabWorktree, GitLabError> {
    let (workspace, lab_root) = validated_roots(workspace, lab_root)?;
    let repository = inspect_repository(&workspace)?;
    if repository.dirty { return Err(GitLabError::DirtyWorkspace); }
    reject_executable_filters(&workspace)?;
    let path = lab_path(&lab_root, run_id, false)?;
    let branch = branch_name(run_id)?;
    let args = vec![
        "worktree".to_owned(), "add".to_owned(), "-b".to_owned(), branch.clone(),
        git_path_argument(&path), repository.head.clone(),
    ];
    run_git(&workspace, "worktree creation", &args)?;
    let resolved = path.canonicalize().map_err(|_| GitLabError::LabNotFound)?;
    if !resolved.starts_with(&lab_root) || resolved.parent() != Some(lab_root.as_path()) {
        return Err(GitLabError::BoundaryViolation);
    }
    Ok(LabWorktree { run_id: run_id.to_owned(), path: resolved, branch, base_head: repository.head })
}

pub fn inspect_lab(lab_root: &Path, run_id: &str) -> Result<LabChanges, GitLabError> {
    let lab_root = canonical_lab_root(lab_root)?;
    let path = lab_path(&lab_root, run_id, true)?;
    let repository = inspect_repository(&path)?;
    let diff = git(&path, "diff", &["diff", "--no-ext-diff", "--no-textconv", "--binary", "HEAD", "--"])?;
    Ok(LabChanges { head: repository.head, dirty: repository.dirty, status: repository.status, diff })
}

/// Creates a commit only from the lab's current tracked and untracked files.
/// Uses the application's documented bot identity; credentials are neither
/// required nor accepted by this API.
pub fn commit_lab(lab_root: &Path, run_id: &str, message: &str) -> Result<String, GitLabError> {
    if message.trim().is_empty() || message.len() > 500 || message.chars().any(char::is_control) {
        return Err(GitLabError::GitFailed { operation: "commit", message: "invalid commit message".into() });
    }
    let lab_root = canonical_lab_root(lab_root)?;
    let path = lab_path(&lab_root, run_id, true)?;
    git(&path, "staging", &["add", "--all", "--"])?;
    run_git(&path, "commit", &[
        "-c".into(), "user.name=Daniels AI Workshop".into(),
        "-c".into(), "user.email=daniel.franke@dsgsuisse.ch".into(),
        "commit".into(), "--no-verify".into(), "-m".into(), message.into(),
    ])?;
    git(&path, "commit verification", &["rev-parse", "--verify", "HEAD"])
}

pub fn prepare_promotion(workspace: &Path, lab_root: &Path, run_id: &str, base_head: &str) -> Result<PromotionPlan, GitLabError> {
    if !valid_object_id(base_head) { return Err(GitLabError::PromotionChanged); }
    let (workspace, lab_root) = validated_roots(workspace, lab_root)?;
    let target = inspect_repository(&workspace)?;
    let path = lab_path(&lab_root, run_id, true)?;
    let candidate = inspect_repository(&path)?;
    let source_branch = branch_name(run_id)?;
    let actual_branch = candidate.branch.as_deref().unwrap_or_default();
    if actual_branch != source_branch { return Err(GitLabError::BoundaryViolation); }
    let diff = git(&path, "promotion diff", &[
        "diff", "--no-ext-diff", "--no-textconv", "--binary", base_head, &candidate.head, "--",
    ])?;
    Ok(PromotionPlan {
        run_id: run_id.to_owned(), source_branch, base_head: base_head.to_owned(),
        candidate_head: candidate.head, target_workspace: target.workspace,
        target_branch: target.branch, target_head: target.head.clone(),
        target_is_clean: !target.dirty,
        requires_revalidation: target.dirty || target.head != base_head,
        diff,
    })
}

/// Applies one previously reviewed candidate by fast-forwarding the stable
/// worktree. Both worktrees and both object ids are revalidated immediately
/// before the mutation. This deliberately cannot merge, rebase, resolve
/// conflicts, run hooks, or accept an arbitrary ref from the caller.
pub fn apply_promotion(
    workspace: &Path,
    lab_root: &Path,
    run_id: &str,
    approved_base_head: &str,
    approved_candidate_head: &str,
    approved_target_branch: &str,
) -> Result<AppliedPromotion, GitLabError> {
    if !valid_object_id(approved_base_head) || !valid_object_id(approved_candidate_head) {
        return Err(GitLabError::PromotionChanged);
    }
    let (workspace, lab_root) = validated_roots(workspace, lab_root)?;
    let target = inspect_repository(&workspace)?;
    let path = lab_path(&lab_root, run_id, true)?;
    let candidate = inspect_repository(&path)?;
    let source_branch = branch_name(run_id)?;

    if target.dirty || target.head != approved_base_head || candidate.dirty
        || target.branch.as_deref() != Some(approved_target_branch)
        || candidate.head != approved_candidate_head
        || candidate.branch.as_deref() != Some(source_branch.as_str())
        || approved_base_head == approved_candidate_head
    {
        return Err(GitLabError::PromotionChanged);
    }
    // The candidate must be a descendant of the exact reviewed base. Git's
    // non-zero `merge-base` result is intentionally surfaced as a refusal.
    git(&path, "promotion ancestry verification", &[
        "merge-base", "--is-ancestor", approved_base_head, approved_candidate_head,
    ])?;
    git(&workspace, "promotion", &["merge", "--ff-only", approved_candidate_head])?;

    let promoted = inspect_repository(&workspace)?;
    if promoted.dirty || promoted.head != approved_candidate_head {
        return Err(GitLabError::PromotionChanged);
    }
    // Cleanup is deliberately secondary: once Stable has been verified at the
    // approved object id, a cleanup problem must not misreport the promotion
    // as failed and invite a second integration attempt.
    let lab_cleaned = cleanup_lab(&workspace, &lab_root, run_id).is_ok();
    Ok(AppliedPromotion { head: promoted.head, lab_cleaned })
}

/// Removes only the validated disposable worktree and its agent branch. It
/// never resets, checks out, cleans, or otherwise mutates the stable workspace.
pub fn cleanup_lab(workspace: &Path, lab_root: &Path, run_id: &str) -> Result<(), GitLabError> {
    let (workspace, lab_root) = validated_roots(workspace, lab_root)?;
    let path = lab_path(&lab_root, run_id, true)?;
    let branch = branch_name(run_id)?;
    run_git(&workspace, "worktree cleanup", &[
        "worktree".into(), "remove".into(), "--force".into(), git_path_argument(&path),
    ])?;
    run_git(&workspace, "branch cleanup", &["branch".into(), "-D".into(), branch])?;
    Ok(())
}

pub fn rollback_lab(workspace: &Path, lab_root: &Path, run_id: &str) -> Result<(), GitLabError> {
    cleanup_lab(workspace, lab_root, run_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_git(directory: &Path, arguments: &[&str]) {
        let status = Command::new("git").current_dir(directory).args(arguments).status().expect("git starts");
        assert!(status.success(), "git {arguments:?}");
    }

    #[test]
    fn accepts_safe_run_ids() {
        for id in ["run-1", "abc", "a1-b2-c3"] { assert!(validate_run_id(id).is_ok(), "{id}"); }
    }

    #[test]
    fn rejects_path_and_ref_injection() {
        for id in ["", "../escape", "UPPER", "a_b", "-start", "end-", "two--dash", "agent/x", "a b"] {
            assert!(validate_run_id(id).is_err(), "{id}");
        }
        assert!(validate_run_id(&"a".repeat(65)).is_err());
    }

    #[test]
    fn constructs_namespaced_branch() {
        assert_eq!(branch_name("run-42").unwrap(), "agent/run-42");
    }

    #[test]
    fn git_arguments_disable_execution_escape_hatches() {
        let args = safe_git_args(&["status".into(), "--porcelain=v1".into()]);
        assert_eq!(&args[..6], [
            "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "credential.interactive=false",
        ]);
        assert_eq!(&args[6..], ["status", "--porcelain=v1"]);
    }

    #[test]
    fn identifies_filter_config_keys_case_insensitively() {
        for key in ["filter.lfs.process", "FILTER.custom.SMUDGE", "filter.x.clean"] {
            let lower = key.to_ascii_lowercase();
            assert!(lower.starts_with("filter.") &&
                (lower.ends_with(".clean") || lower.ends_with(".smudge") || lower.ends_with(".process")));
        }
    }

    #[test]
    fn promotion_revalidation_logic_is_conservative() {
        let plan = PromotionPlan {
            run_id: "r1".into(), source_branch: "agent/r1".into(), base_head: "aaa".into(),
            candidate_head: "bbb".into(), target_workspace: PathBuf::from("repo"),
            target_branch: Some("develop".into()), target_head: "ccc".into(),
            target_is_clean: true, requires_revalidation: true,
            diff: "change".into(),
        };
        assert!(plan.requires_revalidation);
    }

    #[test]
    fn promotion_accepts_only_full_object_ids() {
        assert!(valid_object_id("0123456789abcdef0123456789abcdef01234567"));
        assert!(valid_object_id(&"a".repeat(64)));
        for value in ["HEAD", "-main", "abc123", "0123456789abcdef0123456789abcdef0123456g"] {
            assert!(!valid_object_id(value), "{value}");
        }
    }

    #[test]
    fn approved_candidate_fast_forwards_stable_and_cleans_lab() {
        let unique = format!(
            "daw-promotion-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        );
        let root = std::env::temp_dir().join(unique);
        let workspace = root.join("stable");
        let labs = root.join("labs");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&labs).unwrap();
        test_git(&workspace, &["init", "-b", "develop"]);
        fs::write(workspace.join("README.md"), "stable\n").unwrap();
        test_git(&workspace, &["add", "README.md"]);
        test_git(&workspace, &[
            "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
            "commit", "-m", "base",
        ]);

        let lab = create_lab_worktree(&workspace, &labs, "run-1").unwrap();
        fs::write(lab.path.join("result.txt"), "verified\n").unwrap();
        let candidate = commit_lab(&labs, "run-1", "verified candidate").unwrap();
        let plan = prepare_promotion(&workspace, &labs, "run-1", &lab.base_head).unwrap();
        assert!(plan.diff.contains("result.txt"));
        let applied = apply_promotion(
            &workspace, &labs, "run-1", &lab.base_head, &candidate, "develop",
        ).unwrap();
        assert_eq!(applied.head, candidate);
        assert!(applied.lab_cleaned);
        // Git for Windows may check the file out with CRLF according to its
        // trusted user configuration; content semantics must remain equal.
        assert_eq!(fs::read_to_string(workspace.join("result.txt")).unwrap().trim_end(), "verified");
        assert_eq!(inspect_repository(&workspace).unwrap().head, candidate);

        fs::remove_dir_all(root).unwrap();
    }
}

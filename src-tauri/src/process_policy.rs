//! Fail-closed policy types for native developer-tool processes.
//!
//! This module deliberately does not expose an execution function. It turns a
//! typed action into an immutable process specification that a separately
//! reviewed runner can execute after workspace and user-approval checks.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

/// The complete command surface available to the developer agent.
///
/// There is intentionally no `Shell`, `Custom`, or free-form argument variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistedAction {
    GitStatus,
    GitDiff,
    GitDiffStaged,
    NpmCi,
    NpmBuild,
    NpmTest,
    CargoTestLocked,
    CargoBuildLocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePolicy {
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub max_processes: u32,
}

impl Default for ResourcePolicy {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15 * 60),
            max_stdout_bytes: 2 * 1024 * 1024,
            max_stderr_bytes: 2 * 1024 * 1024,
            // npm and Cargo need child processes. The future Windows Job Object
            // must enforce this limit for the complete process tree.
            max_processes: 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentPolicy {
    inherited_names: BTreeSet<&'static str>,
    redacted_names: BTreeSet<&'static str>,
}

impl Default for EnvironmentPolicy {
    fn default() -> Self {
        Self {
            inherited_names: BTreeSet::from([
                "PATH",
                "PATHEXT",
                "SYSTEMROOT",
                "WINDIR",
                "TEMP",
                "TMP",
                "USERPROFILE",
                "APPDATA",
                "LOCALAPPDATA",
                // Required by Cargo on Unix development/CI hosts.
                "HOME",
            ]),
            redacted_names: BTreeSet::from([
                "ANTHROPIC_API_KEY",
                "AWS_SECRET_ACCESS_KEY",
                "GITHUB_TOKEN",
                "GH_TOKEN",
                "NPM_TOKEN",
                "OPENAI_API_KEY",
            ]),
        }
    }
}

impl EnvironmentPolicy {
    /// Builds the complete environment for a child after `env_clear()`.
    /// Unknown variables, command-injection hooks such as `NODE_OPTIONS`, and
    /// known credentials are excluded by default.
    pub fn sanitized_environment<I, K, V>(&self, source: I) -> BTreeMap<OsString, OsString>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<OsString>,
        V: Into<OsString>,
    {
        source
            .into_iter()
            .filter_map(|(key, value)| {
                let key = key.into();
                let normalized = key.to_string_lossy().to_ascii_uppercase();
                if self.inherited_names.contains(normalized.as_str())
                    && !self.redacted_names.contains(normalized.as_str())
                {
                    Some((key, value.into()))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Safe representation for logs. Values are never included.
    pub fn log_summary(&self, environment: &BTreeMap<OsString, OsString>) -> Vec<String> {
        environment
            .keys()
            .map(|key| format!("{}=<redacted>", key.to_string_lossy()))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedProcess {
    pub executable: &'static str,
    pub arguments: Vec<&'static str>,
    pub working_directory: PathBuf,
    pub environment: BTreeMap<OsString, OsString>,
    pub resources: ResourcePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessPolicyError {
    WorkspaceUnavailable,
    WorkingDirectoryUnavailable,
    WorkingDirectoryOutsideWorkspace,
    UnsafeResourcePolicy,
}

/// Registry bound to one canonical, previously approved workspace.
#[derive(Debug, Clone)]
pub struct CommandRegistry {
    workspace_root: PathBuf,
    environment_policy: EnvironmentPolicy,
    resources: ResourcePolicy,
}

impl CommandRegistry {
    pub fn for_workspace(workspace_root: &Path) -> Result<Self, ProcessPolicyError> {
        let workspace_root = workspace_root
            .canonicalize()
            .map_err(|_| ProcessPolicyError::WorkspaceUnavailable)?;
        if !workspace_root.is_dir() {
            return Err(ProcessPolicyError::WorkspaceUnavailable);
        }
        Ok(Self {
            workspace_root,
            environment_policy: EnvironmentPolicy::default(),
            resources: ResourcePolicy::default(),
        })
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn with_resources(mut self, resources: ResourcePolicy) -> Result<Self, ProcessPolicyError> {
        if resources.timeout.is_zero()
            || resources.max_stdout_bytes == 0
            || resources.max_stderr_bytes == 0
            || resources.max_processes == 0
        {
            return Err(ProcessPolicyError::UnsafeResourcePolicy);
        }
        self.resources = resources;
        Ok(self)
    }

    pub fn prepare(
        &self,
        action: AllowlistedAction,
        working_directory: &Path,
    ) -> Result<PreparedProcess, ProcessPolicyError> {
        let working_directory = working_directory
            .canonicalize()
            .map_err(|_| ProcessPolicyError::WorkingDirectoryUnavailable)?;
        if !working_directory.is_dir() || !working_directory.starts_with(&self.workspace_root) {
            return Err(ProcessPolicyError::WorkingDirectoryOutsideWorkspace);
        }

        let (executable, arguments) = command_for(action);
        Ok(PreparedProcess {
            executable,
            arguments,
            working_directory,
            environment: self
                .environment_policy
                .sanitized_environment(std::env::vars_os()),
            resources: self.resources.clone(),
        })
    }

    pub fn environment_policy(&self) -> &EnvironmentPolicy {
        &self.environment_policy
    }
}

fn command_for(action: AllowlistedAction) -> (&'static str, Vec<&'static str>) {
    match action {
        AllowlistedAction::GitStatus => (
            platform_executable("git.exe", "git"),
            vec!["status", "--short", "--branch", "--untracked-files=all"],
        ),
        AllowlistedAction::GitDiff => (
            platform_executable("git.exe", "git"),
            vec!["diff", "--no-ext-diff", "--no-textconv"],
        ),
        AllowlistedAction::GitDiffStaged => (
            platform_executable("git.exe", "git"),
            vec!["diff", "--cached", "--no-ext-diff", "--no-textconv"],
        ),
        AllowlistedAction::NpmCi => (platform_executable("npm.cmd", "npm"), vec!["ci"]),
        AllowlistedAction::NpmBuild => (
            platform_executable("npm.cmd", "npm"),
            vec!["run", "build"],
        ),
        AllowlistedAction::NpmTest => (platform_executable("npm.cmd", "npm"), vec!["test"]),
        AllowlistedAction::CargoTestLocked => (
            platform_executable("cargo.exe", "cargo"),
            vec!["test", "--locked"],
        ),
        AllowlistedAction::CargoBuildLocked => (
            platform_executable("cargo.exe", "cargo"),
            vec!["build", "--locked"],
        ),
    }
}

#[cfg(windows)]
const fn platform_executable(windows: &'static str, _other: &'static str) -> &'static str {
    windows
}

#[cfg(not(windows))]
const fn platform_executable(_windows: &'static str, other: &'static str) -> &'static str {
    other
}

/// Applies the strongest process creation flags available in the Rust standard
/// library. `CREATE_NO_WINDOW` avoids a console and `CREATE_NEW_PROCESS_GROUP`
/// permits controlled interruption of the root process.
///
/// These flags do **not** constrain descendants. Before enabling execution on
/// Windows, the runner must add a Job Object with kill-on-close and process
/// limits plus a Restricted Token. That needs audited `windows-sys` bindings,
/// which are intentionally not added by this policy-only module. Until then,
/// callers must fail closed rather than claim process-tree isolation.
#[cfg(windows)]
pub(crate) fn apply_windows_creation_flags(command: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temporary_workspace(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("daw-process-policy-{label}-{nonce}"));
        fs::create_dir_all(&path).expect("create temporary workspace");
        path
    }

    #[test]
    fn actions_resolve_to_exact_arguments() {
        let workspace = temporary_workspace("args");
        let registry = CommandRegistry::for_workspace(&workspace).expect("registry");

        let cargo = registry
            .prepare(AllowlistedAction::CargoTestLocked, &workspace)
            .expect("prepare cargo");
        assert_eq!(cargo.arguments, ["test", "--locked"]);

        let diff = registry
            .prepare(AllowlistedAction::GitDiffStaged, &workspace)
            .expect("prepare diff");
        assert_eq!(
            diff.arguments,
            ["diff", "--cached", "--no-ext-diff", "--no-textconv"]
        );
        fs::remove_dir_all(workspace).expect("remove temporary workspace");
    }

    #[test]
    fn working_directory_must_be_inside_bound_workspace() {
        let workspace = temporary_workspace("inside");
        let outside = temporary_workspace("outside");
        let registry = CommandRegistry::for_workspace(&workspace).expect("registry");

        let result = registry.prepare(AllowlistedAction::GitStatus, &outside);
        assert_eq!(
            result,
            Err(ProcessPolicyError::WorkingDirectoryOutsideWorkspace)
        );
        fs::remove_dir_all(workspace).expect("remove workspace");
        fs::remove_dir_all(outside).expect("remove outside");
    }

    #[test]
    fn environment_is_allowlisted_and_log_values_are_redacted() {
        let policy = EnvironmentPolicy::default();
        let clean = policy.sanitized_environment([
            ("PATH", "C:\\tools"),
            ("OPENAI_API_KEY", "secret"),
            ("NODE_OPTIONS", "--require=evil.js"),
        ]);

        assert_eq!(
            clean.get(&OsString::from("PATH")),
            Some(&OsString::from("C:\\tools"))
        );
        assert!(!clean.contains_key(&OsString::from("OPENAI_API_KEY")));
        assert!(!clean.contains_key(&OsString::from("NODE_OPTIONS")));
        assert_eq!(policy.log_summary(&clean), ["PATH=<redacted>"]);
    }

    #[test]
    fn zero_resource_limits_fail_closed() {
        let workspace = temporary_workspace("limits");
        let registry = CommandRegistry::for_workspace(&workspace).expect("registry");
        let unsafe_policy = ResourcePolicy {
            timeout: Duration::ZERO,
            ..ResourcePolicy::default()
        };
        assert!(matches!(
            registry.with_resources(unsafe_policy),
            Err(ProcessPolicyError::UnsafeResourcePolicy)
        ));
        fs::remove_dir_all(workspace).expect("remove temporary workspace");
    }
}

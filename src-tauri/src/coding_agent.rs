//! Safe, provider-neutral contracts for coding-agent integrations.
//!
//! This module intentionally contains no process spawning, shell execution, or
//! network access. A future OpenCode sidecar must implement these contracts and
//! remain subject to [`CodingAgentPolicy`] and workspace-boundary checks in the
//! native application.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A discrete operation an adapter may offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentCapability {
    AnalyzeRepository,
    SearchWorkspace,
    ReadWorkspaceFiles,
    ProposeChanges,
    WriteWorkspaceFiles,
    InspectGit,
    CreateCommit,
    RunAllowlistedCommand,
    StartSidecar,
    AccessNetwork,
}

/// Approval needed before a capability or plan step may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRequirement {
    /// The operation is allowed without an interactive approval.
    None,
    /// The user must approve the complete plan before execution starts.
    Plan,
    /// The user must approve the individual step immediately before execution.
    Step,
    /// The operation is disabled by policy and cannot be approved at runtime.
    Denied,
}

/// Lifecycle state of an agent plan or one of its steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Draft,
    AwaitingApproval,
    Approved,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

/// A bounded, reviewable action in an agent plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStep {
    pub id: String,
    pub title: String,
    pub description: String,
    pub capability: AgentCapability,
    pub approval: ApprovalRequirement,
    pub status: AgentStatus,
    /// Workspace-relative paths the step expects to access.
    #[serde(default)]
    pub affected_paths: Vec<String>,
}

/// A complete proposed coding task. Plans are data only and are safe to show in
/// the UI before an adapter receives permission to execute individual steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPlan {
    pub id: String,
    pub workspace_id: String,
    pub objective: String,
    pub status: AgentStatus,
    #[serde(default)]
    pub steps: Vec<AgentStep>,
}

/// Structured activity emitted by an adapter for display and audit logging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEvent {
    PlanCreated { plan_id: String },
    ApprovalRequested {
        plan_id: String,
        step_id: Option<String>,
        requirement: ApprovalRequirement,
    },
    StepStarted { plan_id: String, step_id: String },
    StepProgress {
        plan_id: String,
        step_id: String,
        message: String,
    },
    StepCompleted { plan_id: String, step_id: String },
    StepFailed {
        plan_id: String,
        step_id: String,
        message: String,
    },
    PlanCompleted { plan_id: String },
    PlanCancelled { plan_id: String, reason: String },
}

/// Native policy applied independently of an adapter's own security model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodingAgentPolicy {
    /// Stable application-owned identifier for the registered workspace.
    pub workspace_id: String,
    /// Canonical workspace root. Implementations must reject paths outside it.
    pub workspace_root: String,
    #[serde(default)]
    pub allowed_capabilities: BTreeSet<AgentCapability>,
    #[serde(default)]
    pub allowlisted_commands: BTreeSet<String>,
    pub require_plan_approval: bool,
    pub require_write_approval: bool,
    pub require_command_approval: bool,
    pub allow_network: bool,
    pub allow_sidecar: bool,
}

impl CodingAgentPolicy {
    /// Creates a conservative read-only policy for a registered workspace.
    pub fn secure_default(
        workspace_id: impl Into<String>,
        workspace_root: impl Into<String>,
    ) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            workspace_root: workspace_root.into(),
            allowed_capabilities: BTreeSet::from([
                AgentCapability::AnalyzeRepository,
                AgentCapability::SearchWorkspace,
                AgentCapability::ReadWorkspaceFiles,
                AgentCapability::ProposeChanges,
                AgentCapability::InspectGit,
            ]),
            allowlisted_commands: BTreeSet::new(),
            require_plan_approval: true,
            require_write_approval: true,
            require_command_approval: true,
            allow_network: false,
            allow_sidecar: false,
        }
    }

    pub fn approval_for(&self, capability: AgentCapability) -> ApprovalRequirement {
        if !self.allowed_capabilities.contains(&capability) {
            return ApprovalRequirement::Denied;
        }

        match capability {
            AgentCapability::WriteWorkspaceFiles | AgentCapability::CreateCommit
                if self.require_write_approval =>
            {
                ApprovalRequirement::Step
            }
            AgentCapability::RunAllowlistedCommand if self.require_command_approval => {
                ApprovalRequirement::Step
            }
            AgentCapability::AccessNetwork if !self.allow_network => ApprovalRequirement::Denied,
            AgentCapability::StartSidecar if !self.allow_sidecar => ApprovalRequirement::Denied,
            _ if self.require_plan_approval => ApprovalRequirement::Plan,
            _ => ApprovalRequirement::None,
        }
    }
}

/// Errors returned by an adapter without exposing secrets or raw command lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum CodingAgentError {
    CapabilityDenied(String),
    ApprovalRequired(String),
    InvalidPlan(String),
    WorkspaceViolation(String),
    AdapterUnavailable(String),
    ExecutionFailed(String),
}

/// Provider-neutral interface for a future local/headless coding agent.
///
/// Implementations must not treat advertised capabilities as authorization;
/// every operation remains constrained by the supplied native policy.
pub trait CodingAgentAdapter: Send + Sync {
    fn id(&self) -> &str;
    fn display_name(&self) -> &str;
    fn capabilities(&self) -> BTreeSet<AgentCapability>;

    fn create_plan(
        &self,
        objective: &str,
        policy: &CodingAgentPolicy,
    ) -> Result<AgentPlan, CodingAgentError>;

    fn execute_step(
        &self,
        plan: &AgentPlan,
        step_id: &str,
        policy: &CodingAgentPolicy,
    ) -> Result<Vec<AgentEvent>, CodingAgentError>;

    fn cancel(&self, plan_id: &str) -> Result<AgentEvent, CodingAgentError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_default_is_read_only_and_offline() {
        let policy = CodingAgentPolicy::secure_default("workspace-1", "C:\\repo");

        assert!(!policy.allow_network);
        assert!(!policy.allow_sidecar);
        assert!(policy.allowlisted_commands.is_empty());
        assert_eq!(
            policy.approval_for(AgentCapability::ReadWorkspaceFiles),
            ApprovalRequirement::Plan
        );
        assert_eq!(
            policy.approval_for(AgentCapability::WriteWorkspaceFiles),
            ApprovalRequirement::Denied
        );
        assert_eq!(
            policy.approval_for(AgentCapability::AccessNetwork),
            ApprovalRequirement::Denied
        );
    }

    #[test]
    fn policy_and_plan_round_trip_through_json() {
        let policy = CodingAgentPolicy::secure_default("workspace-1", "C:\\repo");
        let encoded = serde_json::to_string(&policy).expect("policy should serialize");
        let decoded: CodingAgentPolicy =
            serde_json::from_str(&encoded).expect("policy should deserialize");
        assert_eq!(decoded, policy);

        let plan = AgentPlan {
            id: "plan-1".into(),
            workspace_id: "workspace-1".into(),
            objective: "Review the project".into(),
            status: AgentStatus::Draft,
            steps: vec![AgentStep {
                id: "step-1".into(),
                title: "Inspect repository".into(),
                description: "Read repository metadata".into(),
                capability: AgentCapability::AnalyzeRepository,
                approval: ApprovalRequirement::Plan,
                status: AgentStatus::Draft,
                affected_paths: vec!["Cargo.toml".into()],
            }],
        };
        let encoded = serde_json::to_string(&plan).expect("plan should serialize");
        let decoded: AgentPlan =
            serde_json::from_str(&encoded).expect("plan should deserialize");
        assert_eq!(decoded, plan);
    }

    #[test]
    fn event_uses_stable_tagged_representation() {
        let event = AgentEvent::StepStarted {
            plan_id: "plan-1".into(),
            step_id: "step-1".into(),
        };
        let value = serde_json::to_value(event).expect("event should serialize");

        assert_eq!(value["type"], "step_started");
        assert_eq!(value["plan_id"], "plan-1");
    }
}

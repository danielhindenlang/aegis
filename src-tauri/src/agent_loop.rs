//! Deterministic, bounded workflow for the Developer Agent.
//!
//! This module is deliberately an orchestration contract only. It neither
//! starts processes nor performs filesystem or network I/O. Native adapters
//! implement [`ToolExecutor`] and must still enforce workspace boundaries and
//! the application policy at the point of execution.

use crate::agent_orchestrator::ApprovalBinding;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopPhase {
    Analyze,
    Plan,
    Approval,
    Checkpoint,
    Edit,
    Review,
    Test,
    Repair,
    Ready,
    Failed,
    Cancelled,
}

impl LoopPhase {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Ready | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopLimits {
    pub max_turns: u32,
    pub max_tool_calls: u32,
    pub max_repair_cycles: u32,
    pub max_duration_ms: u64,
}

impl Default for LoopLimits {
    fn default() -> Self {
        Self {
            max_turns: 40,
            max_tool_calls: 80,
            max_repair_cycles: 3,
            max_duration_ms: 30 * 60 * 1_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryAnalysis {
    pub head: String,
    pub summary: String,
    #[serde(default)]
    pub relevant_paths: Vec<String>,
    #[serde(default)]
    pub detected_checks: Vec<CheckKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub id: String,
    pub title: String,
    pub rationale: String,
    #[serde(default)]
    pub affected_paths: Vec<String>,
    #[serde(default)]
    pub proposed_tools: Vec<ToolProposal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredPlan {
    pub objective: String,
    pub expected_diff_hash: String,
    pub steps: Vec<PlanStep>,
}

/// Commands are categories, never caller-supplied command lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    FrontendBuild,
    FrontendTest,
    RustCheck,
    RustTest,
    RustClippy,
    TauriBuildNoBundle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum AllowedTool {
    SearchWorkspace { query: String },
    ReadFile { relative_path: String },
    InspectGit,
    CreateCheckpoint { label: String },
    WriteFile {
        relative_path: String,
        expected_hash: String,
        content: String,
    },
    ApplyPatch {
        relative_path: String,
        expected_hash: String,
        patch: String,
    },
    RunCheck { check: CheckKind },
}

impl AllowedTool {
    pub fn is_mutating(&self) -> bool {
        matches!(
            self,
            Self::CreateCheckpoint { .. } | Self::WriteFile { .. } | Self::ApplyPatch { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolProposal {
    pub id: String,
    pub purpose: String,
    pub tool: AllowedTool,
    /// Required for every mutating operation and compared byte-for-byte with
    /// the approval consumed by `agent_orchestrator`.
    pub approval_binding: Option<ApprovalBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutcome {
    pub proposal_id: String,
    pub success: bool,
    pub summary: String,
    #[serde(default)]
    pub artifact_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub passed: bool,
    pub summary: String,
    #[serde(default)]
    pub failed_checks: Vec<CheckKind>,
}

/// Implemented only by the trusted native tool broker. The loop never accepts
/// an arbitrary executable name, argument vector, shell expression or URL.
pub trait ToolExecutor {
    type Error;
    fn execute(&mut self, proposal: &ToolProposal) -> Result<ToolOutcome, Self::Error>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLoop {
    pub run_id: String,
    pub project_id: String,
    pub workspace_id: String,
    pub phase: LoopPhase,
    pub started_at_ms: u64,
    pub limits: LoopLimits,
    pub turns_used: u32,
    pub tool_calls_used: u32,
    pub repair_cycles_used: u32,
    pub cancellation_requested: bool,
    pub analysis: Option<RepositoryAnalysis>,
    pub plan: Option<StructuredPlan>,
    pub approved_binding: Option<ApprovalBinding>,
    pub checkpoint_id: Option<String>,
    pub last_verification: Option<VerificationResult>,
    /// A persisted guard against overlapping writes after a crash/restart.
    mutation_in_flight: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LoopAction {
    AnalysisCompleted { analysis: RepositoryAnalysis },
    PlanCompleted {
        plan: StructuredPlan,
        approval_binding: ApprovalBinding,
    },
    ApprovalAccepted { binding: ApprovalBinding },
    CheckpointCreated { checkpoint_id: String },
    EditsCompleted,
    ReviewPassed,
    ReviewRejected { reason: String },
    VerificationCompleted { result: VerificationResult },
    RepairPrepared,
    Cancel { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum LoopError {
    InvalidConfiguration(String),
    InvalidInput(String),
    InvalidTransition { from: LoopPhase, action: String },
    ApprovalMismatch,
    ApprovalRequired,
    ToolNotAllowedInPhase,
    MutationAlreadyInFlight,
    Cancelled,
    TurnLimitReached,
    ToolCallLimitReached,
    RepairLimitReached,
    TimeLimitReached,
    ExecutorFailed(String),
}

impl AgentLoop {
    pub fn new(
        run_id: impl Into<String>,
        project_id: impl Into<String>,
        workspace_id: impl Into<String>,
        started_at_ms: u64,
        limits: LoopLimits,
    ) -> Result<Self, LoopError> {
        let run_id = run_id.into();
        let project_id = project_id.into();
        let workspace_id = workspace_id.into();
        if [run_id.as_str(), project_id.as_str(), workspace_id.as_str()]
            .iter()
            .any(|value| value.trim().is_empty())
        {
            return Err(LoopError::InvalidConfiguration(
                "run, project and workspace ids must not be empty".into(),
            ));
        }
        if limits.max_turns == 0 || limits.max_tool_calls == 0 || limits.max_duration_ms == 0 {
            return Err(LoopError::InvalidConfiguration(
                "turn, tool-call and duration limits must be greater than zero".into(),
            ));
        }
        Ok(Self {
            run_id,
            project_id,
            workspace_id,
            phase: LoopPhase::Analyze,
            started_at_ms,
            limits,
            turns_used: 0,
            tool_calls_used: 0,
            repair_cycles_used: 0,
            cancellation_requested: false,
            analysis: None,
            plan: None,
            approved_binding: None,
            checkpoint_id: None,
            last_verification: None,
            mutation_in_flight: false,
        })
    }

    pub fn request_cancellation(&mut self) {
        self.cancellation_requested = true;
    }

    /// Pure, deterministic state transition. Time is supplied by the native
    /// caller so tests and persisted resumptions do not depend on a wall clock.
    pub fn apply(&mut self, action: LoopAction, now_ms: u64) -> Result<LoopPhase, LoopError> {
        if let LoopAction::Cancel { reason } = &action {
            if reason.trim().is_empty() {
                return Err(LoopError::InvalidInput("cancel reason is required".into()));
            }
            if !self.phase.is_terminal() {
                self.cancellation_requested = true;
                self.phase = LoopPhase::Cancelled;
                self.mutation_in_flight = false;
            }
            return Ok(self.phase);
        }
        self.check_budget(now_ms, false)?;
        self.turns_used += 1;

        let next = match (self.phase, action) {
            (LoopPhase::Analyze, LoopAction::AnalysisCompleted { analysis }) => {
                validate_analysis(&analysis)?;
                self.analysis = Some(analysis);
                LoopPhase::Plan
            }
            (
                LoopPhase::Plan,
                LoopAction::PlanCompleted {
                    plan,
                    approval_binding,
                },
            ) => {
                validate_plan(&plan, &approval_binding)?;
                validate_binding_scope(self, &approval_binding)?;
                if self.analysis.as_ref().map(|value| value.head.as_str())
                    != Some(approval_binding.head.as_str())
                    || plan.expected_diff_hash != approval_binding.diff_hash
                {
                    return Err(LoopError::ApprovalMismatch);
                }
                self.plan = Some(plan);
                // This is the expected binding, not an authorization.
                self.approved_binding = Some(approval_binding);
                LoopPhase::Approval
            }
            (LoopPhase::Approval, LoopAction::ApprovalAccepted { binding }) => {
                if self.approved_binding.as_ref() != Some(&binding) {
                    return Err(LoopError::ApprovalMismatch);
                }
                LoopPhase::Checkpoint
            }
            (LoopPhase::Checkpoint, LoopAction::CheckpointCreated { checkpoint_id }) => {
                if checkpoint_id.trim().is_empty() {
                    return Err(LoopError::InvalidInput("checkpoint id is required".into()));
                }
                self.checkpoint_id = Some(checkpoint_id);
                LoopPhase::Edit
            }
            (LoopPhase::Edit, LoopAction::EditsCompleted) => LoopPhase::Review,
            (LoopPhase::Review, LoopAction::ReviewPassed) => LoopPhase::Test,
            (LoopPhase::Review, LoopAction::ReviewRejected { reason }) => {
                if reason.trim().is_empty() {
                    return Err(LoopError::InvalidInput("review reason is required".into()));
                }
                self.begin_repair()?
            }
            (LoopPhase::Test, LoopAction::VerificationCompleted { result }) => {
                if result.summary.trim().is_empty() {
                    return Err(LoopError::InvalidInput("verification summary is required".into()));
                }
                let passed = result.passed;
                self.last_verification = Some(result);
                if passed {
                    LoopPhase::Ready
                } else {
                    self.begin_repair()?
                }
            }
            (LoopPhase::Repair, LoopAction::RepairPrepared) => LoopPhase::Edit,
            (from, action) => {
                return Err(LoopError::InvalidTransition {
                    from,
                    action: action_name(&action).into(),
                })
            }
        };
        self.phase = next;
        Ok(next)
    }

    /// Executes exactly one typed proposal. Calls are synchronous and writes
    /// are protected by a persisted single-mutation guard.
    pub fn execute_tool<E: ToolExecutor>(
        &mut self,
        proposal: &ToolProposal,
        executor: &mut E,
        now_ms: u64,
    ) -> Result<ToolOutcome, LoopError>
    where
        E::Error: ToString,
    {
        self.check_budget(now_ms, true)?;
        validate_proposal(proposal)?;
        if !tool_allowed(self.phase, &proposal.tool) {
            return Err(LoopError::ToolNotAllowedInPhase);
        }
        if proposal.tool.is_mutating() {
            if self.mutation_in_flight {
                return Err(LoopError::MutationAlreadyInFlight);
            }
            if proposal.approval_binding.as_ref() != self.approved_binding.as_ref() {
                return Err(LoopError::ApprovalRequired);
            }
            self.mutation_in_flight = true;
        }

        self.tool_calls_used += 1;
        let result = executor
            .execute(proposal)
            .map_err(|error| LoopError::ExecutorFailed(error.to_string()));
        self.mutation_in_flight = false;
        let outcome = result?;
        if outcome.proposal_id != proposal.id || outcome.summary.trim().is_empty() {
            return Err(LoopError::InvalidInput("executor returned an invalid outcome".into()));
        }
        Ok(outcome)
    }

    fn begin_repair(&mut self) -> Result<LoopPhase, LoopError> {
        if self.repair_cycles_used >= self.limits.max_repair_cycles {
            self.phase = LoopPhase::Failed;
            return Err(LoopError::RepairLimitReached);
        }
        self.repair_cycles_used += 1;
        Ok(LoopPhase::Repair)
    }

    fn check_budget(&mut self, now_ms: u64, tool_call: bool) -> Result<(), LoopError> {
        if self.cancellation_requested {
            self.phase = LoopPhase::Cancelled;
            self.mutation_in_flight = false;
            return Err(LoopError::Cancelled);
        }
        if self.phase.is_terminal() {
            return Err(LoopError::InvalidTransition {
                from: self.phase,
                action: "continue".into(),
            });
        }
        if now_ms.saturating_sub(self.started_at_ms) >= self.limits.max_duration_ms {
            self.phase = LoopPhase::Failed;
            return Err(LoopError::TimeLimitReached);
        }
        if self.turns_used >= self.limits.max_turns {
            self.phase = LoopPhase::Failed;
            return Err(LoopError::TurnLimitReached);
        }
        if tool_call && self.tool_calls_used >= self.limits.max_tool_calls {
            self.phase = LoopPhase::Failed;
            return Err(LoopError::ToolCallLimitReached);
        }
        Ok(())
    }
}

fn validate_analysis(analysis: &RepositoryAnalysis) -> Result<(), LoopError> {
    if analysis.head.trim().is_empty() || analysis.summary.trim().is_empty() {
        return Err(LoopError::InvalidInput("analysis head and summary are required".into()));
    }
    Ok(())
}

fn validate_plan(
    plan: &StructuredPlan,
    expected_binding: &ApprovalBinding,
) -> Result<(), LoopError> {
    if plan.objective.trim().is_empty()
        || plan.expected_diff_hash.trim().is_empty()
        || plan.steps.is_empty()
        || plan.steps.iter().any(|step| {
            step.id.trim().is_empty() || step.title.trim().is_empty() || step.rationale.trim().is_empty()
        })
    {
        return Err(LoopError::InvalidInput("plan is incomplete".into()));
    }
    let mut step_ids = std::collections::BTreeSet::new();
    let mut proposal_ids = std::collections::BTreeSet::new();
    for step in &plan.steps {
        if !step_ids.insert(step.id.as_str()) {
            return Err(LoopError::InvalidInput("plan step ids must be unique".into()));
        }
        for proposal in &step.proposed_tools {
            validate_proposal(proposal)?;
            if !proposal_ids.insert(proposal.id.as_str()) {
                return Err(LoopError::InvalidInput(
                    "tool proposal ids must be unique".into(),
                ));
            }
            if proposal.tool.is_mutating()
                && proposal.approval_binding.as_ref() != Some(expected_binding)
            {
                return Err(LoopError::ApprovalMismatch);
            }
        }
    }
    Ok(())
}

fn validate_binding_scope(agent: &AgentLoop, binding: &ApprovalBinding) -> Result<(), LoopError> {
    if binding.project_id != agent.project_id
        || binding.workspace_id != agent.workspace_id
        || binding.workspace_root.trim().is_empty()
        || binding.head.trim().is_empty()
        || binding.tool_name.trim().is_empty()
        || binding.tool_args_hash.trim().is_empty()
        || binding.diff_hash.trim().is_empty()
    {
        return Err(LoopError::ApprovalMismatch);
    }
    Ok(())
}

fn validate_proposal(proposal: &ToolProposal) -> Result<(), LoopError> {
    if proposal.id.trim().is_empty() || proposal.purpose.trim().is_empty() {
        return Err(LoopError::InvalidInput("proposal id and purpose are required".into()));
    }
    match &proposal.tool {
        AllowedTool::ReadFile { relative_path }
        | AllowedTool::WriteFile { relative_path, .. }
        | AllowedTool::ApplyPatch { relative_path, .. } => {
            let path = relative_path.replace('\\', "/");
            if path.is_empty()
                || path.starts_with('/')
                || path.split('/').any(|part| part == "..")
                || (path.len() > 1 && path.as_bytes()[1] == b':')
            {
                return Err(LoopError::InvalidInput("path must be workspace-relative".into()));
            }
        }
        _ => {}
    }
    Ok(())
}

fn tool_allowed(phase: LoopPhase, tool: &AllowedTool) -> bool {
    match phase {
        LoopPhase::Analyze | LoopPhase::Plan => matches!(
            tool,
            AllowedTool::SearchWorkspace { .. }
                | AllowedTool::ReadFile { .. }
                | AllowedTool::InspectGit
        ),
        LoopPhase::Checkpoint => matches!(tool, AllowedTool::CreateCheckpoint { .. }),
        LoopPhase::Edit | LoopPhase::Repair => matches!(
            tool,
            AllowedTool::SearchWorkspace { .. }
                | AllowedTool::ReadFile { .. }
                | AllowedTool::InspectGit
                | AllowedTool::WriteFile { .. }
                | AllowedTool::ApplyPatch { .. }
        ),
        LoopPhase::Review => matches!(
            tool,
            AllowedTool::SearchWorkspace { .. }
                | AllowedTool::ReadFile { .. }
                | AllowedTool::InspectGit
        ),
        LoopPhase::Test => matches!(tool, AllowedTool::RunCheck { .. }),
        _ => false,
    }
}

fn action_name(action: &LoopAction) -> &'static str {
    match action {
        LoopAction::AnalysisCompleted { .. } => "analysis_completed",
        LoopAction::PlanCompleted { .. } => "plan_completed",
        LoopAction::ApprovalAccepted { .. } => "approval_accepted",
        LoopAction::CheckpointCreated { .. } => "checkpoint_created",
        LoopAction::EditsCompleted => "edits_completed",
        LoopAction::ReviewPassed => "review_passed",
        LoopAction::ReviewRejected { .. } => "review_rejected",
        LoopAction::VerificationCompleted { .. } => "verification_completed",
        LoopAction::RepairPrepared => "repair_prepared",
        LoopAction::Cancel { .. } => "cancel",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> ApprovalBinding {
        ApprovalBinding {
            project_id: "p1".into(),
            workspace_id: "w1".into(),
            workspace_root: r"C:\repo".into(),
            head: "abc123".into(),
            tool_name: "developer_plan".into(),
            tool_args_hash: "args-hash".into(),
            diff_hash: "diff-hash".into(),
        }
    }

    fn analysis() -> RepositoryAnalysis {
        RepositoryAnalysis {
            head: "abc123".into(),
            summary: "React and Rust application".into(),
            relevant_paths: vec!["src/App.tsx".into()],
            detected_checks: vec![CheckKind::FrontendBuild, CheckKind::RustTest],
        }
    }

    fn proposal(tool: AllowedTool, approval_binding: Option<ApprovalBinding>) -> ToolProposal {
        ToolProposal {
            id: "tool-1".into(),
            purpose: "bounded operation".into(),
            tool,
            approval_binding,
        }
    }

    fn plan() -> StructuredPlan {
        StructuredPlan {
            objective: "Implement feature".into(),
            expected_diff_hash: "diff-hash".into(),
            steps: vec![PlanStep {
                id: "s1".into(),
                title: "Update file".into(),
                rationale: "Required by objective".into(),
                affected_paths: vec!["src/App.tsx".into()],
                proposed_tools: vec![],
            }],
        }
    }

    fn loop_at(start: u64) -> AgentLoop {
        AgentLoop::new("r1", "p1", "w1", start, LoopLimits::default()).unwrap()
    }

    fn advance_to_edit(agent: &mut AgentLoop) {
        agent
            .apply(LoopAction::AnalysisCompleted { analysis: analysis() }, 1)
            .unwrap();
        agent
            .apply(
                LoopAction::PlanCompleted {
                    plan: plan(),
                    approval_binding: binding(),
                },
                2,
            )
            .unwrap();
        agent
            .apply(LoopAction::ApprovalAccepted { binding: binding() }, 3)
            .unwrap();
        agent
            .apply(
                LoopAction::CheckpointCreated {
                    checkpoint_id: "checkpoint-1".into(),
                },
                4,
            )
            .unwrap();
    }

    #[test]
    fn complete_workflow_reaches_ready() {
        let mut agent = loop_at(0);
        advance_to_edit(&mut agent);
        agent.apply(LoopAction::EditsCompleted, 5).unwrap();
        agent.apply(LoopAction::ReviewPassed, 6).unwrap();
        agent
            .apply(
                LoopAction::VerificationCompleted {
                    result: VerificationResult {
                        passed: true,
                        summary: "all checks passed".into(),
                        failed_checks: vec![],
                    },
                },
                7,
            )
            .unwrap();
        assert_eq!(agent.phase, LoopPhase::Ready);
        assert_eq!(agent.turns_used, 7);
    }

    #[test]
    fn approval_is_exactly_bound_and_required_for_writes() {
        let mut agent = loop_at(0);
        agent
            .apply(LoopAction::AnalysisCompleted { analysis: analysis() }, 1)
            .unwrap();
        agent
            .apply(
                LoopAction::PlanCompleted {
                    plan: plan(),
                    approval_binding: binding(),
                },
                2,
            )
            .unwrap();
        let mut wrong = binding();
        wrong.head = "changed".into();
        assert_eq!(
            agent.apply(LoopAction::ApprovalAccepted { binding: wrong }, 3),
            Err(LoopError::ApprovalMismatch)
        );
        assert_eq!(agent.phase, LoopPhase::Approval);
    }

    struct FakeExecutor;
    impl ToolExecutor for FakeExecutor {
        type Error = String;
        fn execute(&mut self, proposal: &ToolProposal) -> Result<ToolOutcome, Self::Error> {
            Ok(ToolOutcome {
                proposal_id: proposal.id.clone(),
                success: true,
                summary: "done".into(),
                artifact_refs: vec![],
            })
        }
    }

    #[test]
    fn executor_accepts_only_typed_phase_appropriate_tools() {
        let mut agent = loop_at(0);
        let mut executor = FakeExecutor;
        let read = proposal(
            AllowedTool::ReadFile {
                relative_path: "src/lib.rs".into(),
            },
            None,
        );
        assert!(agent.execute_tool(&read, &mut executor, 1).is_ok());

        let write = proposal(
            AllowedTool::WriteFile {
                relative_path: "src/lib.rs".into(),
                expected_hash: "old-hash".into(),
                content: "new".into(),
            },
            None,
        );
        assert_eq!(
            agent.execute_tool(&write, &mut executor, 2),
            Err(LoopError::ToolNotAllowedInPhase)
        );

        advance_to_edit(&mut agent);
        assert_eq!(
            agent.execute_tool(&write, &mut executor, 5),
            Err(LoopError::ApprovalRequired)
        );
        let approved_write = proposal(write.tool.clone(), Some(binding()));
        assert!(agent
            .execute_tool(&approved_write, &mut executor, 6)
            .is_ok());
    }

    #[test]
    fn traversal_absolute_paths_and_raw_commands_are_impossible() {
        let mut agent = loop_at(0);
        let mut executor = FakeExecutor;
        for path in ["../secret", r"C:\secret", "/etc/passwd"] {
            let read = proposal(
                AllowedTool::ReadFile {
                    relative_path: path.into(),
                },
                None,
            );
            assert!(matches!(
                agent.execute_tool(&read, &mut executor, 1),
                Err(LoopError::InvalidInput(_))
            ));
        }
    }

    #[test]
    fn cancellation_and_limits_fail_closed() {
        let mut cancelled = loop_at(0);
        cancelled.request_cancellation();
        assert_eq!(
            cancelled.apply(LoopAction::AnalysisCompleted { analysis: analysis() }, 1),
            Err(LoopError::Cancelled)
        );
        assert_eq!(cancelled.phase, LoopPhase::Cancelled);

        let limits = LoopLimits {
            max_turns: 1,
            max_tool_calls: 1,
            max_repair_cycles: 0,
            max_duration_ms: 10,
        };
        let mut timed = AgentLoop::new("r", "p", "w", 10, limits).unwrap();
        assert_eq!(
            timed.apply(LoopAction::AnalysisCompleted { analysis: analysis() }, 20),
            Err(LoopError::TimeLimitReached)
        );
        assert_eq!(timed.phase, LoopPhase::Failed);
    }

    #[test]
    fn failed_checks_enter_bounded_repair_cycle() {
        let mut agent = loop_at(0);
        advance_to_edit(&mut agent);
        agent.apply(LoopAction::EditsCompleted, 5).unwrap();
        agent.apply(LoopAction::ReviewPassed, 6).unwrap();
        let failure = VerificationResult {
            passed: false,
            summary: "rust tests failed".into(),
            failed_checks: vec![CheckKind::RustTest],
        };
        assert_eq!(
            agent
                .apply(
                    LoopAction::VerificationCompleted {
                        result: failure,
                    },
                    7,
                )
                .unwrap(),
            LoopPhase::Repair
        );
        assert_eq!(agent.repair_cycles_used, 1);
        agent.apply(LoopAction::RepairPrepared, 8).unwrap();
        assert_eq!(agent.phase, LoopPhase::Edit);
    }

    #[test]
    fn serde_round_trip_preserves_budgets_and_guard() {
        let mut agent = loop_at(0);
        advance_to_edit(&mut agent);
        let json = serde_json::to_string(&agent).unwrap();
        let restored: AgentLoop = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, agent);
        assert_eq!(restored.turns_used, 4);
    }
}

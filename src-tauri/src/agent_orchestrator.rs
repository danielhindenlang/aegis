//! Security-critical lifecycle and approval contracts for agent runs.
//!
//! This module deliberately performs no I/O and does not execute tools. The
//! native command layer is expected to persist every returned [`AuditReceipt`]
//! before carrying out the corresponding side effect.

use serde::{Deserialize, Serialize};

/// Lifecycle of one coding-agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Draft,
    Planned,
    AwaitingApproval,
    Approved,
    Executing,
    Verifying,
    Succeeded,
    Failed,
    RolledBack,
    Cancelled,
}

impl RunState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::RolledBack | Self::Cancelled
        )
    }

    /// Returns true only for explicitly supported lifecycle transitions.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Planned)
                | (Self::Draft, Self::Cancelled)
                | (Self::Planned, Self::AwaitingApproval)
                | (Self::Planned, Self::Cancelled)
                | (Self::AwaitingApproval, Self::Approved)
                | (Self::AwaitingApproval, Self::Cancelled)
                | (Self::Approved, Self::Executing)
                | (Self::Approved, Self::Cancelled)
                | (Self::Executing, Self::Verifying)
                | (Self::Executing, Self::Failed)
                | (Self::Executing, Self::RolledBack)
                | (Self::Executing, Self::Cancelled)
                | (Self::Verifying, Self::Succeeded)
                | (Self::Verifying, Self::Failed)
                | (Self::Verifying, Self::RolledBack)
                | (Self::Verifying, Self::Cancelled)
                | (Self::Failed, Self::RolledBack)
        )
    }
}

/// Immutable values to which a user approval is bound.
///
/// Hashes must be produced by the native layer with a collision-resistant
/// digest (SHA-256 or stronger). Empty fields are rejected fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    pub project_id: String,
    pub workspace_id: String,
    /// Canonical workspace root captured when approval was requested.
    pub workspace_root: String,
    /// Git HEAD object id, or a native-layer sentinel such as `unborn`.
    pub head: String,
    pub tool_name: String,
    /// Digest of canonical serialized tool arguments.
    pub tool_args_hash: String,
    /// Digest of the exact proposed diff; use a digest of an empty diff for
    /// read-only actions.
    pub diff_hash: String,
}

impl ApprovalBinding {
    fn validate(&self) -> Result<(), OrchestratorError> {
        let fields = [
            ("project_id", self.project_id.as_str()),
            ("workspace_id", self.workspace_id.as_str()),
            ("workspace_root", self.workspace_root.as_str()),
            ("head", self.head.as_str()),
            ("tool_name", self.tool_name.as_str()),
            ("tool_args_hash", self.tool_args_hash.as_str()),
            ("diff_hash", self.diff_hash.as_str()),
        ];

        if let Some((field, _)) = fields.iter().find(|(_, value)| value.trim().is_empty()) {
            return Err(OrchestratorError::InvalidApproval(format!(
                "approval binding field {field} must not be empty"
            )));
        }
        Ok(())
    }
}

/// A single-use authorization held only by the native orchestration layer.
/// Never deserialize this type from an untrusted frontend request; restore it
/// only from the application-owned persistence layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGrant {
    pub approval_id: String,
    pub run_id: String,
    pub binding: ApprovalBinding,
    pub approved_by: String,
    /// Unix timestamp in milliseconds.
    pub issued_at_ms: u64,
    /// Unix timestamp in milliseconds. The grant is invalid at this instant.
    pub expires_at_ms: u64,
    #[serde(default)]
    used_at_ms: Option<u64>,
}

impl ApprovalGrant {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        approval_id: impl Into<String>,
        run_id: impl Into<String>,
        binding: ApprovalBinding,
        approved_by: impl Into<String>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, OrchestratorError> {
        let grant = Self {
            approval_id: approval_id.into(),
            run_id: run_id.into(),
            binding,
            approved_by: approved_by.into(),
            issued_at_ms,
            expires_at_ms,
            used_at_ms: None,
        };
        grant.validate_new()?;
        Ok(grant)
    }

    pub fn is_used(&self) -> bool {
        self.used_at_ms.is_some()
    }

    pub fn used_at_ms(&self) -> Option<u64> {
        self.used_at_ms
    }

    fn validate_new(&self) -> Result<(), OrchestratorError> {
        self.binding.validate()?;
        if self.approval_id.trim().is_empty()
            || self.run_id.trim().is_empty()
            || self.approved_by.trim().is_empty()
        {
            return Err(OrchestratorError::InvalidApproval(
                "approval id, run id and approver must not be empty".into(),
            ));
        }
        if self.expires_at_ms <= self.issued_at_ms {
            return Err(OrchestratorError::InvalidApproval(
                "approval expiry must be after issuance".into(),
            ));
        }
        Ok(())
    }

    fn consume(
        &mut self,
        run_id: &str,
        actual: &ApprovalBinding,
        now_ms: u64,
    ) -> Result<(), OrchestratorError> {
        if self.used_at_ms.is_some() {
            return Err(OrchestratorError::ApprovalAlreadyUsed);
        }
        if now_ms < self.issued_at_ms {
            return Err(OrchestratorError::ApprovalNotYetValid);
        }
        if now_ms >= self.expires_at_ms {
            return Err(OrchestratorError::ApprovalExpired);
        }
        actual.validate()?;
        if self.run_id != run_id || &self.binding != actual {
            return Err(OrchestratorError::ApprovalBindingMismatch);
        }
        self.used_at_ms = Some(now_ms);
        Ok(())
    }
}

/// Durable evidence for every accepted state change or consumed approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub run_id: String,
    pub sequence: u64,
    pub occurred_at_ms: u64,
    pub event: AuditEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditEvent {
    Transition {
        from: RunState,
        to: RunState,
        actor: String,
        reason: String,
    },
    ApprovalConsumed {
        approval_id: String,
        approved_by: String,
        binding: ApprovalBinding,
    },
}

/// In-memory authoritative state. Persistence belongs to the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRun {
    pub run_id: String,
    pub state: RunState,
    next_audit_sequence: u64,
}

impl AgentRun {
    pub fn new(run_id: impl Into<String>) -> Result<Self, OrchestratorError> {
        let run_id = run_id.into();
        if run_id.trim().is_empty() {
            return Err(OrchestratorError::InvalidRunId);
        }
        Ok(Self {
            run_id,
            state: RunState::Draft,
            next_audit_sequence: 1,
        })
    }

    pub fn transition(
        &mut self,
        next: RunState,
        actor: impl Into<String>,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<AuditReceipt, OrchestratorError> {
        let actor = actor.into();
        let reason = reason.into();
        if actor.trim().is_empty() || reason.trim().is_empty() {
            return Err(OrchestratorError::MissingAuditContext);
        }
        if !self.state.can_transition_to(next) {
            return Err(OrchestratorError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }

        let from = self.state;
        self.state = next;
        Ok(self.receipt(
            now_ms,
            AuditEvent::Transition {
                from,
                to: next,
                actor,
                reason,
            },
        ))
    }

    /// Consumes a matching grant and moves AwaitingApproval -> Approved.
    ///
    /// No mutation occurs if any check fails. The caller must durably store
    /// both receipts before executing a side effect.
    pub fn approve(
        &mut self,
        grant: &mut ApprovalGrant,
        actual: &ApprovalBinding,
        now_ms: u64,
    ) -> Result<[AuditReceipt; 2], OrchestratorError> {
        if self.state != RunState::AwaitingApproval {
            return Err(OrchestratorError::InvalidTransition {
                from: self.state,
                to: RunState::Approved,
            });
        }

        // Consume only after every run-level precondition has passed.
        grant.consume(&self.run_id, actual, now_ms)?;
        let approval_receipt = self.receipt(
            now_ms,
            AuditEvent::ApprovalConsumed {
                approval_id: grant.approval_id.clone(),
                approved_by: grant.approved_by.clone(),
                binding: grant.binding.clone(),
            },
        );
        let transition_receipt = self
            .transition(
                RunState::Approved,
                grant.approved_by.clone(),
                format!("approval {} consumed", grant.approval_id),
                now_ms,
            )
            .expect("AwaitingApproval -> Approved is statically valid");
        Ok([approval_receipt, transition_receipt])
    }

    fn receipt(&mut self, occurred_at_ms: u64, event: AuditEvent) -> AuditReceipt {
        let receipt = AuditReceipt {
            run_id: self.run_id.clone(),
            sequence: self.next_audit_sequence,
            occurred_at_ms,
            event,
        };
        self.next_audit_sequence = self.next_audit_sequence.saturating_add(1);
        receipt
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum OrchestratorError {
    InvalidRunId,
    MissingAuditContext,
    InvalidTransition { from: RunState, to: RunState },
    InvalidApproval(String),
    ApprovalNotYetValid,
    ApprovalExpired,
    ApprovalAlreadyUsed,
    ApprovalBindingMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> ApprovalBinding {
        ApprovalBinding {
            project_id: "project-1".into(),
            workspace_id: "workspace-1".into(),
            workspace_root: r"C:\work\repo".into(),
            head: "0123456789abcdef".into(),
            tool_name: "workspace_apply_patch".into(),
            tool_args_hash: "args-sha256".into(),
            diff_hash: "diff-sha256".into(),
        }
    }

    fn awaiting_run() -> AgentRun {
        let mut run = AgentRun::new("run-1").unwrap();
        run.transition(RunState::Planned, "agent", "plan ready", 1)
            .unwrap();
        run.transition(
            RunState::AwaitingApproval,
            "agent",
            "write requires approval",
            2,
        )
        .unwrap();
        run
    }

    fn grant() -> ApprovalGrant {
        ApprovalGrant::issue("approval-1", "run-1", binding(), "user", 10, 20).unwrap()
    }

    #[test]
    fn happy_path_reaches_success_with_ordered_audit_receipts() {
        let mut run = awaiting_run();
        let mut grant = grant();
        let receipts = run.approve(&mut grant, &binding(), 12).unwrap();
        assert_eq!(receipts[0].sequence, 3);
        assert_eq!(receipts[1].sequence, 4);
        assert!(grant.is_used());
        assert_eq!(run.state, RunState::Approved);

        run.transition(RunState::Executing, "agent", "begin", 13)
            .unwrap();
        run.transition(RunState::Verifying, "agent", "changes applied", 14)
            .unwrap();
        run.transition(RunState::Succeeded, "verifier", "tests passed", 15)
            .unwrap();
        assert!(run.state.is_terminal());
    }

    #[test]
    fn skips_retries_and_terminal_transitions_are_rejected() {
        let mut run = AgentRun::new("run-1").unwrap();
        assert_eq!(
            run.transition(RunState::Executing, "agent", "skip", 1),
            Err(OrchestratorError::InvalidTransition {
                from: RunState::Draft,
                to: RunState::Executing
            })
        );
        run.transition(RunState::Cancelled, "user", "stop", 2)
            .unwrap();
        assert!(run
            .transition(RunState::Draft, "agent", "restart", 3)
            .is_err());
    }

    #[test]
    fn approval_is_bound_to_every_security_relevant_value() {
        let original = binding();
        let mutations: Vec<Box<dyn Fn(&mut ApprovalBinding)>> = vec![
            Box::new(|b| b.project_id.push('x')),
            Box::new(|b| b.workspace_id.push('x')),
            Box::new(|b| b.workspace_root.push_str("\\other")),
            Box::new(|b| b.head.push('x')),
            Box::new(|b| b.tool_name.push('x')),
            Box::new(|b| b.tool_args_hash.push('x')),
            Box::new(|b| b.diff_hash.push('x')),
        ];

        for mutate in mutations {
            let mut actual = original.clone();
            mutate(&mut actual);
            let mut run = awaiting_run();
            let mut grant = grant();
            assert_eq!(
                run.approve(&mut grant, &actual, 12),
                Err(OrchestratorError::ApprovalBindingMismatch)
            );
            assert!(!grant.is_used());
            assert_eq!(run.state, RunState::AwaitingApproval);
        }
    }

    #[test]
    fn approval_is_single_use_and_expiry_is_exclusive() {
        let mut run = awaiting_run();
        let mut used_grant = grant();
        run.approve(&mut used_grant, &binding(), 12).unwrap();

        let mut second_run = awaiting_run();
        assert_eq!(
            second_run.approve(&mut used_grant, &binding(), 13),
            Err(OrchestratorError::ApprovalAlreadyUsed)
        );

        let mut expired = grant();
        let mut third_run = awaiting_run();
        assert_eq!(
            third_run.approve(&mut expired, &binding(), 20),
            Err(OrchestratorError::ApprovalExpired)
        );
        assert!(!expired.is_used());
    }

    #[test]
    fn future_and_wrong_run_approvals_fail_closed_without_mutation() {
        let mut run = awaiting_run();
        let mut grant = grant();
        assert_eq!(
            run.approve(&mut grant, &binding(), 9),
            Err(OrchestratorError::ApprovalNotYetValid)
        );
        assert!(!grant.is_used());

        let mut wrong_run = ApprovalGrant::issue(
            "approval-2",
            "other-run",
            binding(),
            "user",
            10,
            20,
        )
        .unwrap();
        assert_eq!(
            run.approve(&mut wrong_run, &binding(), 12),
            Err(OrchestratorError::ApprovalBindingMismatch)
        );
        assert!(!wrong_run.is_used());
    }

    #[test]
    fn invalid_grants_and_missing_audit_context_are_rejected() {
        let mut invalid = binding();
        invalid.diff_hash.clear();
        assert!(ApprovalGrant::issue("a", "r", invalid, "user", 1, 2).is_err());
        assert!(ApprovalGrant::issue("a", "r", binding(), "user", 2, 2).is_err());

        let mut run = AgentRun::new("run-1").unwrap();
        assert_eq!(
            run.transition(RunState::Planned, "", "plan", 1),
            Err(OrchestratorError::MissingAuditContext)
        );
        assert_eq!(run.state, RunState::Draft);
    }

    #[test]
    fn serde_round_trip_preserves_consumed_grant_and_run_sequence() {
        let mut run = awaiting_run();
        let mut grant = grant();
        run.approve(&mut grant, &binding(), 12).unwrap();

        let grant_json = serde_json::to_string(&grant).unwrap();
        let decoded_grant: ApprovalGrant = serde_json::from_str(&grant_json).unwrap();
        assert_eq!(decoded_grant, grant);

        let run_json = serde_json::to_string(&run).unwrap();
        let mut decoded_run: AgentRun = serde_json::from_str(&run_json).unwrap();
        let receipt = decoded_run
            .transition(RunState::Executing, "agent", "resume", 13)
            .unwrap();
        assert_eq!(receipt.sequence, 5);
    }
}

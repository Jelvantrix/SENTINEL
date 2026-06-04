use crate::{ResponseError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Response orchestration — staged action queue with approval flow (P6).
/// Human-controlled automation: no destructive actions without explicit approval.
pub struct ResponseOrchestrator {
    staged_actions: Vec<StagedAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedAction {
    pub action_id: Uuid,
    pub action_type: ActionType,
    pub target: String,
    pub description: String,
    pub staged_by: String,
    pub staged_at: DateTime<Utc>,
    pub status: ActionStatus,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    pub executed_at: Option<DateTime<Utc>>,
    pub outcome: Option<String>,
    pub case_ref: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionType {
    Isolate,
    Quarantine,
    Block,
    DisableAccount,
    Rollback,
    RestartService,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Staged,
    Approved,
    Executing,
    Completed,
    Failed,
    Cancelled,
}

impl ResponseOrchestrator {
    pub fn new() -> Self {
        Self {
            staged_actions: Vec::new(),
        }
    }

    /// Stage an action for approval (never auto-execute)
    pub fn stage_action(
        &mut self,
        action_type: ActionType,
        target: String,
        description: String,
        staged_by: String,
        case_ref: Option<Uuid>,
    ) -> Uuid {
        let action_id = Uuid::new_v4();
        self.staged_actions.push(StagedAction {
            action_id,
            action_type,
            target,
            description,
            staged_by,
            staged_at: Utc::now(),
            status: ActionStatus::Staged,
            approved_by: None,
            approved_at: None,
            executed_at: None,
            outcome: None,
            case_ref,
        });
        action_id
    }

    /// Approve a staged action (requires human decision)
    pub fn approve_action(&mut self, action_id: &Uuid, approved_by: String) -> Result<()> {
        let action = self
            .staged_actions
            .iter_mut()
            .find(|a| a.action_id == *action_id)
            .ok_or_else(|| ResponseError::NotApproved("Action not found".into()))?;

        if action.status != ActionStatus::Staged {
            return Err(ResponseError::NotApproved(
                "Action not in staged state".into(),
            ));
        }

        action.status = ActionStatus::Approved;
        action.approved_by = Some(approved_by);
        action.approved_at = Some(Utc::now());
        Ok(())
    }

    /// Cancel a staged action
    pub fn cancel_action(&mut self, action_id: &Uuid) -> Result<()> {
        let action = self
            .staged_actions
            .iter_mut()
            .find(|a| a.action_id == *action_id)
            .ok_or_else(|| ResponseError::Failed("Action not found".into()))?;

        action.status = ActionStatus::Cancelled;
        Ok(())
    }

    /// Get all pending (staged) actions
    pub fn pending_actions(&self) -> Vec<&StagedAction> {
        self.staged_actions
            .iter()
            .filter(|a| a.status == ActionStatus::Staged)
            .collect()
    }

    pub fn action_count(&self) -> usize {
        self.staged_actions.len()
    }
}

impl Default for ResponseOrchestrator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage_and_approve() {
        let mut orch = ResponseOrchestrator::new();

        let action_id = orch.stage_action(
            ActionType::Isolate,
            "workstation-01".to_string(),
            "Isolate compromised workstation".to_string(),
            "analyst1".to_string(),
            None,
        );

        assert_eq!(orch.pending_actions().len(), 1);

        orch.approve_action(&action_id, "team_lead".to_string())
            .unwrap();

        assert_eq!(orch.pending_actions().len(), 0);
    }

    #[test]
    fn test_cancel_action() {
        let mut orch = ResponseOrchestrator::new();
        let action_id = orch.stage_action(
            ActionType::Block,
            "10.0.0.5".to_string(),
            "Block suspicious IP".to_string(),
            "analyst1".to_string(),
            None,
        );

        orch.cancel_action(&action_id).unwrap();
        assert_eq!(orch.pending_actions().len(), 0);
    }
}

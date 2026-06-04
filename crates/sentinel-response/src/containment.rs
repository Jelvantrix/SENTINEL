use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Containment controller — manages network isolation and process
/// containment workflows for incident response.
pub struct ContainmentController {
    actions: Vec<ContainmentAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainmentAction {
    pub action_id: Uuid,
    pub target_asset: Uuid,
    pub action_type: ContainmentType,
    pub status: ContainmentStatus,
    pub initiated_by: String,
    pub initiated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub approval_required: bool,
    pub approved_by: Option<String>,
    pub rollback_plan: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentType {
    NetworkIsolation,
    ProcessTermination,
    AccountDisable,
    ServiceStop,
    FirewallBlock,
    DnsBlackhole,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentStatus {
    Proposed,
    Approved,
    InProgress,
    Active,
    RolledBack,
    Failed,
}

impl ContainmentController {
    pub fn new() -> Self {
        Self {
            actions: Vec::new(),
        }
    }

    /// Propose a containment action (requires approval before execution)
    pub fn propose(
        &mut self,
        target_asset: Uuid,
        action_type: ContainmentType,
        analyst: &str,
        rollback_plan: Option<String>,
    ) -> Uuid {
        let action = ContainmentAction {
            action_id: Uuid::new_v4(),
            target_asset,
            action_type,
            status: ContainmentStatus::Proposed,
            initiated_by: analyst.to_string(),
            initiated_at: Utc::now(),
            completed_at: None,
            approval_required: true,
            approved_by: None,
            rollback_plan,
            notes: Vec::new(),
        };
        let id = action.action_id;
        self.actions.push(action);
        id
    }

    /// Approve a proposed containment action
    pub fn approve(&mut self, action_id: &Uuid, approver: &str) -> bool {
        if let Some(action) = self.actions.iter_mut().find(|a| a.action_id == *action_id) {
            if action.status == ContainmentStatus::Proposed {
                action.status = ContainmentStatus::Approved;
                action.approved_by = Some(approver.to_string());
                return true;
            }
        }
        false
    }

    /// Execute an approved containment action
    pub fn execute(&mut self, action_id: &Uuid) -> crate::Result<()> {
        let action = self
            .actions
            .iter_mut()
            .find(|a| a.action_id == *action_id)
            .ok_or_else(|| crate::ResponseError::Failed("Action not found".to_string()))?;

        if action.status != ContainmentStatus::Approved {
            return Err(crate::ResponseError::NotApproved(
                "Action must be approved before execution".to_string(),
            ));
        }

        action.status = ContainmentStatus::Active;
        action.completed_at = Some(Utc::now());
        Ok(())
    }

    /// Roll back a containment action
    pub fn rollback(&mut self, action_id: &Uuid, analyst: &str) -> crate::Result<()> {
        let action = self
            .actions
            .iter_mut()
            .find(|a| a.action_id == *action_id)
            .ok_or_else(|| crate::ResponseError::Failed("Action not found".to_string()))?;

        action.status = ContainmentStatus::RolledBack;
        action.notes.push(format!("Rolled back by {} at {}", analyst, Utc::now()));
        Ok(())
    }

    pub fn active_containments(&self) -> Vec<&ContainmentAction> {
        self.actions
            .iter()
            .filter(|a| a.status == ContainmentStatus::Active)
            .collect()
    }

    pub fn pending_approvals(&self) -> Vec<&ContainmentAction> {
        self.actions
            .iter()
            .filter(|a| a.status == ContainmentStatus::Proposed)
            .collect()
    }
}

impl Default for ContainmentController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_containment_workflow() {
        let mut controller = ContainmentController::new();
        let asset_id = Uuid::new_v4();

        let action_id = controller.propose(
            asset_id,
            ContainmentType::NetworkIsolation,
            "analyst1",
            Some("Re-enable network adapter".to_string()),
        );

        assert_eq!(controller.pending_approvals().len(), 1);

        // Can't execute without approval
        assert!(controller.execute(&action_id).is_err());

        // Approve and execute
        controller.approve(&action_id, "team_lead");
        controller.execute(&action_id).unwrap();

        assert_eq!(controller.active_containments().len(), 1);

        // Rollback
        controller.rollback(&action_id, "analyst1").unwrap();
        assert_eq!(controller.active_containments().len(), 0);
    }
}

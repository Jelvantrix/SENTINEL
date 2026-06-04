use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Controlled rollback workflow — diff-based revert with approval.
pub struct RollbackManager {
    plans: Vec<RollbackPlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackPlan {
    pub plan_id: Uuid,
    pub target_asset: Uuid,
    pub description: String,
    pub steps: Vec<RollbackStep>,
    pub status: RollbackStatus,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub approved_by: Option<String>,
    pub executed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackStep {
    pub step_number: u32,
    pub action: String,
    pub target: String,
    pub from_state: String,
    pub to_state: String,
    pub reversible: bool,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RollbackStatus {
    Draft,
    PendingApproval,
    Approved,
    InProgress,
    Completed,
    Failed,
    Cancelled,
}

impl RollbackManager {
    pub fn new() -> Self {
        Self { plans: Vec::new() }
    }

    /// Create a rollback plan
    pub fn create_plan(
        &mut self,
        target_asset: Uuid,
        description: &str,
        analyst: &str,
    ) -> Uuid {
        let plan = RollbackPlan {
            plan_id: Uuid::new_v4(),
            target_asset,
            description: description.to_string(),
            steps: Vec::new(),
            status: RollbackStatus::Draft,
            created_by: analyst.to_string(),
            created_at: Utc::now(),
            approved_by: None,
            executed_at: None,
        };
        let id = plan.plan_id;
        self.plans.push(plan);
        id
    }

    /// Add a step to a rollback plan
    pub fn add_step(
        &mut self,
        plan_id: &Uuid,
        action: &str,
        target: &str,
        from_state: &str,
        to_state: &str,
        reversible: bool,
    ) -> crate::Result<()> {
        let plan = self
            .plans
            .iter_mut()
            .find(|p| p.plan_id == *plan_id)
            .ok_or_else(|| crate::ResponseError::Failed("Plan not found".to_string()))?;

        let step_number = plan.steps.len() as u32 + 1;
        plan.steps.push(RollbackStep {
            step_number,
            action: action.to_string(),
            target: target.to_string(),
            from_state: from_state.to_string(),
            to_state: to_state.to_string(),
            reversible,
            completed: false,
        });

        Ok(())
    }

    /// Submit plan for approval
    pub fn submit_for_approval(&mut self, plan_id: &Uuid) -> crate::Result<()> {
        let plan = self
            .plans
            .iter_mut()
            .find(|p| p.plan_id == *plan_id)
            .ok_or_else(|| crate::ResponseError::Failed("Plan not found".to_string()))?;

        if plan.steps.is_empty() {
            return Err(crate::ResponseError::Failed("Plan has no steps".to_string()));
        }

        plan.status = RollbackStatus::PendingApproval;
        Ok(())
    }

    /// Approve a rollback plan
    pub fn approve(&mut self, plan_id: &Uuid, approver: &str) -> crate::Result<()> {
        let plan = self
            .plans
            .iter_mut()
            .find(|p| p.plan_id == *plan_id)
            .ok_or_else(|| crate::ResponseError::Failed("Plan not found".to_string()))?;

        plan.status = RollbackStatus::Approved;
        plan.approved_by = Some(approver.to_string());
        Ok(())
    }

    pub fn pending_plans(&self) -> Vec<&RollbackPlan> {
        self.plans
            .iter()
            .filter(|p| p.status == RollbackStatus::PendingApproval)
            .collect()
    }
}

impl Default for RollbackManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rollback_workflow() {
        let mut manager = RollbackManager::new();
        let asset = Uuid::new_v4();

        let plan_id = manager.create_plan(asset, "Revert firewall changes", "analyst1");

        manager
            .add_step(&plan_id, "revert", "iptables", "ACCEPT all", "DROP all", true)
            .unwrap();

        manager.submit_for_approval(&plan_id).unwrap();
        assert_eq!(manager.pending_plans().len(), 1);

        manager.approve(&plan_id, "team_lead").unwrap();
    }
}

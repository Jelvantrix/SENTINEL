//! Automatic threat containment — isolate compromised systems instantly.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Containment action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainmentAction {
    /// Action ID.
    pub action_id: Uuid,
    /// Target system.
    pub target: String,
    /// Action type.
    pub action_type: ContainmentType,
    /// Reason.
    pub reason: String,
    /// Triggered at.
    pub triggered_at: DateTime<Utc>,
    /// Auto or manual.
    pub is_automatic: bool,
    /// Status.
    pub status: ActionStatus,
    /// Rollback possible.
    pub rollback_available: bool,
}

/// Types of containment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ContainmentType {
    /// Full network isolation.
    NetworkIsolation,
    /// Process kill.
    ProcessTermination,
    /// Account lockout.
    AccountLockout,
    /// Service shutdown.
    ServiceShutdown,
    /// DNS blackhole.
    DnsBlackhole,
    /// Firewall block.
    FirewallBlock,
    /// USB disable.
    UsbDisable,
}

/// Action status.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ActionStatus {
    /// Pending approval.
    Pending,
    /// Executing.
    Executing,
    /// Active.
    Active,
    /// Rolled back.
    RolledBack,
    /// Failed.
    Failed,
}

/// Auto-containment policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainmentPolicy {
    /// Enable automatic containment.
    pub auto_enabled: bool,
    /// Risk threshold for auto-containment (0-100).
    pub risk_threshold: u32,
    /// Maximum auto actions before requiring manual approval.
    pub max_auto_actions: u32,
    /// Always require approval for these actions.
    pub require_approval: Vec<ContainmentType>,
}

impl Default for ContainmentPolicy {
    fn default() -> Self {
        Self {
            auto_enabled: true,
            risk_threshold: 80,
            max_auto_actions: 5,
            require_approval: vec![ContainmentType::NetworkIsolation, ContainmentType::AccountLockout],
        }
    }
}

/// Decide containment actions based on risk score.
pub fn decide_containment(risk_score: u32, threat_type: &str, policy: &ContainmentPolicy) -> Vec<ContainmentAction> {
    if !policy.auto_enabled || risk_score < policy.risk_threshold { return Vec::new(); }

    let mut actions = Vec::new();
    let now = Utc::now();

    match threat_type {
        "ransomware" => {
            actions.push(ContainmentAction {
                action_id: Uuid::now_v7(), target: "affected_host".into(),
                action_type: ContainmentType::NetworkIsolation,
                reason: "Ransomware detected — isolating to prevent spread".into(),
                triggered_at: now, is_automatic: true, status: ActionStatus::Pending,
                rollback_available: true,
            });
            actions.push(ContainmentAction {
                action_id: Uuid::now_v7(), target: "malware_process".into(),
                action_type: ContainmentType::ProcessTermination,
                reason: "Terminating ransomware process".into(),
                triggered_at: now, is_automatic: true, status: ActionStatus::Pending,
                rollback_available: false,
            });
        }
        "lateral_movement" => {
            actions.push(ContainmentAction {
                action_id: Uuid::now_v7(), target: "compromised_account".into(),
                action_type: ContainmentType::AccountLockout,
                reason: "Lateral movement detected — locking compromised account".into(),
                triggered_at: now, is_automatic: true, status: ActionStatus::Pending,
                rollback_available: true,
            });
        }
        "c2" => {
            actions.push(ContainmentAction {
                action_id: Uuid::now_v7(), target: "c2_domain".into(),
                action_type: ContainmentType::DnsBlackhole,
                reason: "C2 communication detected — sinkholing domain".into(),
                triggered_at: now, is_automatic: true, status: ActionStatus::Pending,
                rollback_available: true,
            });
        }
        _ => {
            actions.push(ContainmentAction {
                action_id: Uuid::now_v7(), target: "threat_source".into(),
                action_type: ContainmentType::FirewallBlock,
                reason: format!("High risk threat ({threat_type}) — blocking at firewall"),
                triggered_at: now, is_automatic: true, status: ActionStatus::Pending,
                rollback_available: true,
            });
        }
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ransomware_containment() {
        let policy = ContainmentPolicy::default();
        let actions = decide_containment(95, "ransomware", &policy);
        assert!(actions.len() >= 2);
        assert!(actions.iter().any(|a| a.action_type == ContainmentType::NetworkIsolation));
    }

    #[test]
    fn test_below_threshold() {
        let policy = ContainmentPolicy::default();
        let actions = decide_containment(50, "suspicious", &policy);
        assert!(actions.is_empty());
    }
}

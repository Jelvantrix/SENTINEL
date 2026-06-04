//! Pretexting scenarios for social engineering assessments.

use serde::{Deserialize, Serialize};

/// Pretext scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PretextScenario {
    /// Scenario name.
    pub name: String,
    /// Role to impersonate.
    pub role: String,
    /// Objective.
    pub objective: String,
    /// Information to gather.
    pub target_info: Vec<String>,
    /// Effectiveness rating (1-10).
    pub effectiveness: u8,
}

/// Built-in pretext scenarios.
pub fn pretext_scenarios() -> Vec<PretextScenario> {
    vec![
        PretextScenario { name: "IT Help Desk".into(), role: "IT Support Technician".into(), objective: "Obtain credentials for 'system maintenance'".into(), target_info: vec!["Username".into(), "Password".into(), "VPN access".into()], effectiveness: 8 },
        PretextScenario { name: "New Employee".into(), role: "New team member".into(), objective: "Get access to internal systems".into(), target_info: vec!["WiFi password".into(), "Internal tools access".into(), "Badge access".into()], effectiveness: 7 },
        PretextScenario { name: "Vendor/Contractor".into(), role: "Third-party vendor".into(), objective: "Gain physical or system access".into(), target_info: vec!["Network access".into(), "Server room access".into()], effectiveness: 6 },
        PretextScenario { name: "Executive Assistant".into(), role: "CEO's assistant".into(), objective: "Urgent wire transfer authorization".into(), target_info: vec!["Financial authorization".into(), "Banking details".into()], effectiveness: 7 },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pretext_scenarios() {
        assert!(pretext_scenarios().len() >= 4);
    }
}

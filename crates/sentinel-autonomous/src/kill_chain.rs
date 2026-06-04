//! Kill chain disruption — automatically break the attack at the weakest link.

use serde::{Deserialize, Serialize};

/// Kill chain stage with disruption options.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillChainStage {
    /// Stage name.
    pub stage: String,
    /// Is this stage currently active.
    pub active: bool,
    /// Disruption options.
    pub disruption_options: Vec<DisruptionOption>,
    /// Effectiveness of disruption (0-10).
    pub effectiveness: u8,
}

/// A disruption option.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisruptionOption {
    /// Action description.
    pub action: String,
    /// Impact on attacker (0-10).
    pub attacker_impact: u8,
    /// Risk to defender (0-10).
    pub defender_risk: u8,
    /// Can be automated.
    pub automatable: bool,
    /// D3FEND technique.
    pub d3fend_technique: Option<String>,
}

/// Build kill chain with disruption options for each stage.
pub fn build_disruption_plan(active_stages: &[&str]) -> Vec<KillChainStage> {
    let all_stages = vec![
        ("Reconnaissance", vec![
            DisruptionOption { action: "Deploy honeypots".into(), attacker_impact: 6, defender_risk: 1, automatable: true, d3fend_technique: Some("D3-DTP".into()) },
            DisruptionOption { action: "Block scanning IPs".into(), attacker_impact: 4, defender_risk: 1, automatable: true, d3fend_technique: Some("D3-NI".into()) },
        ], 6),
        ("Initial Access", vec![
            DisruptionOption { action: "Quarantine phishing emails".into(), attacker_impact: 8, defender_risk: 2, automatable: true, d3fend_technique: Some("D3-MFA".into()) },
            DisruptionOption { action: "Block malicious URLs".into(), attacker_impact: 7, defender_risk: 1, automatable: true, d3fend_technique: Some("D3-DNSAL".into()) },
        ], 8),
        ("Execution", vec![
            DisruptionOption { action: "Kill malicious process".into(), attacker_impact: 9, defender_risk: 2, automatable: true, d3fend_technique: Some("D3-PT".into()) },
            DisruptionOption { action: "Block script interpreters".into(), attacker_impact: 7, defender_risk: 5, automatable: false, d3fend_technique: None },
        ], 9),
        ("Persistence", vec![
            DisruptionOption { action: "Remove persistence mechanisms".into(), attacker_impact: 9, defender_risk: 3, automatable: true, d3fend_technique: Some("D3-FE".into()) },
        ], 8),
        ("Lateral Movement", vec![
            DisruptionOption { action: "Network segmentation".into(), attacker_impact: 9, defender_risk: 3, automatable: true, d3fend_technique: Some("D3-NI".into()) },
            DisruptionOption { action: "Reset all credentials".into(), attacker_impact: 8, defender_risk: 4, automatable: false, d3fend_technique: Some("D3-CR".into()) },
        ], 9),
        ("Exfiltration", vec![
            DisruptionOption { action: "Block outbound to C2".into(), attacker_impact: 10, defender_risk: 2, automatable: true, d3fend_technique: Some("D3-OTF".into()) },
            DisruptionOption { action: "Enable DLP".into(), attacker_impact: 7, defender_risk: 1, automatable: true, d3fend_technique: None },
        ], 9),
    ];

    all_stages.into_iter().map(|(stage, options, eff)| {
        KillChainStage {
            stage: stage.to_string(),
            active: active_stages.iter().any(|s| s.eq_ignore_ascii_case(stage)),
            disruption_options: options,
            effectiveness: eff,
        }
    }).collect()
}

/// Find the optimal disruption point.
pub fn optimal_disruption(stages: &[KillChainStage]) -> Option<&KillChainStage> {
    stages.iter()
        .filter(|s| s.active)
        .max_by_key(|s| s.effectiveness)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_disruption_plan() {
        let plan = build_disruption_plan(&["Reconnaissance", "Lateral Movement"]);
        assert!(plan.iter().filter(|s| s.active).count() == 2);
    }

    #[test]
    fn test_optimal_disruption() {
        let plan = build_disruption_plan(&["Reconnaissance", "Execution"]);
        let optimal = optimal_disruption(&plan).unwrap();
        assert_eq!(optimal.stage, "Execution");
    }
}

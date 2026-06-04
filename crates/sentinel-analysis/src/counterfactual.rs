//! Counterfactual analysis — "what if" scenarios for investigations.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentProjection {
    pub alert_id: Uuid,
    pub projected_progression: Vec<ProjectionStep>,
    pub estimated_impact: ImpactLevel,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectionStep {
    pub step: usize,
    pub description: String,
    pub probability: f64,
    pub technique: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ImpactLevel { Critical, High, Medium, Low, Negligible }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlEfficacy {
    pub control_name: String,
    pub would_have_detected: bool,
    pub detection_stage: Option<String>,
    pub confidence: f64,
    pub reasoning: String,
}

pub struct CounterfactualAnalyzer;

impl CounterfactualAnalyzer {
    pub fn new() -> Self { Self }

    pub fn project_ignored_alert(&self, _alert_type: &str, severity: u8) -> IncidentProjection {
        let steps = match severity {
            s if s >= 8 => vec![
                ProjectionStep { step: 1, description: "Initial compromise deepens".to_string(), probability: 0.8, technique: None },
                ProjectionStep { step: 2, description: "Lateral movement likely".to_string(), probability: 0.6, technique: Some("T1021".to_string()) },
                ProjectionStep { step: 3, description: "Data exfiltration possible".to_string(), probability: 0.4, technique: Some("T1048".to_string()) },
            ],
            s if s >= 5 => vec![
                ProjectionStep { step: 1, description: "Threat persists undetected".to_string(), probability: 0.7, technique: None },
                ProjectionStep { step: 2, description: "Possible privilege escalation".to_string(), probability: 0.3, technique: Some("T1548".to_string()) },
            ],
            _ => vec![
                ProjectionStep { step: 1, description: "Low-risk, likely benign".to_string(), probability: 0.2, technique: None },
            ],
        };

        IncidentProjection {
            alert_id: Uuid::new_v4(),
            estimated_impact: if severity >= 8 { ImpactLevel::High } else if severity >= 5 { ImpactLevel::Medium } else { ImpactLevel::Low },
            confidence: 0.5,
            projected_progression: steps,
        }
    }
}

impl Default for CounterfactualAnalyzer {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_projection() {
        let analyzer = CounterfactualAnalyzer::new();
        let proj = analyzer.project_ignored_alert("ransomware", 9);
        assert_eq!(proj.estimated_impact, ImpactLevel::High);
        assert!(proj.projected_progression.len() >= 2);
    }
}

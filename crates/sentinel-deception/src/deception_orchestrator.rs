//! Deception orchestrator — coordinates all deception assets and generates unified reports.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::attacker_profile::{AttackIntent, SkillLevel};

/// Overall deception deployment status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeceptionStatus {
    /// Total honeypots deployed.
    pub honeypots_active: usize,
    /// Total canary tokens deployed.
    pub canaries_deployed: usize,
    /// Total canaries triggered.
    pub canaries_triggered: usize,
    /// Total unique attackers detected.
    pub unique_attackers: usize,
    /// Total interactions captured.
    pub total_interactions: u64,
    /// Active attack sessions.
    pub active_sessions: usize,
    /// Last activity timestamp.
    pub last_activity: Option<DateTime<Utc>>,
    /// Threat level assessment.
    pub threat_level: ThreatLevel,
}

/// Overall threat level.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ThreatLevel {
    /// No suspicious activity.
    Green,
    /// Low-level scanning/probing.
    Yellow,
    /// Active intrusion attempt.
    Orange,
    /// Active breach in progress.
    Red,
    /// APT-level attack detected.
    Critical,
}

/// Deception alert — generated when significant activity is detected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeceptionAlert {
    /// Alert ID.
    pub alert_id: Uuid,
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Alert severity (1-10).
    pub severity: u8,
    /// Alert title.
    pub title: String,
    /// Alert description.
    pub description: String,
    /// Source of the alert (honeypot, canary, trap).
    pub source: AlertSource,
    /// Attacker profile ID.
    pub attacker_id: Option<Uuid>,
    /// Recommended actions.
    pub recommended_actions: Vec<String>,
    /// MITRE ATT&CK techniques.
    pub mitre_techniques: Vec<String>,
}

/// Source of a deception alert.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AlertSource {
    /// From a honeypot service.
    Honeypot(String),
    /// From a canary token.
    Canary(String),
    /// From a network trap.
    NetworkTrap,
    /// From credential monitoring.
    CredentialMonitor,
}

/// Attacker threat report — comprehensive report on a detected attacker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackerReport {
    /// Report ID.
    pub report_id: Uuid,
    /// Generated at.
    pub generated_at: DateTime<Utc>,
    /// Attacker profile.
    pub attacker: AttackerProfileSummary,
    /// Complete timeline of attacker activity.
    pub timeline: Vec<TimelineEntry>,
    /// Risk assessment.
    pub risk_assessment: RiskAssessment,
    /// Recommended response actions.
    pub recommended_actions: Vec<ResponseAction>,
}

/// Summarized attacker profile for reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackerProfileSummary {
    /// IP addresses.
    pub ips: Vec<String>,
    /// Countries.
    pub countries: Vec<String>,
    /// Tools used.
    pub tools: Vec<String>,
    /// Skill level.
    pub skill_level: String,
    /// Intent.
    pub intent: Vec<String>,
    /// Number of sessions.
    pub session_count: u32,
    /// Total commands captured.
    pub total_commands: u32,
    /// Credentials attempted.
    pub credentials_attempted: u32,
}

/// Timeline entry in the attacker report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEntry {
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Event type.
    pub event_type: String,
    /// Description.
    pub description: String,
    /// Severity (1-10).
    pub severity: u8,
    /// MITRE technique.
    pub mitre_technique: Option<String>,
}

/// Risk assessment for an attacker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAssessment {
    /// Overall risk score (0-100).
    pub risk_score: u32,
    /// Probability of successful breach.
    pub breach_probability: f64,
    /// Estimated damage potential.
    pub damage_potential: DamagePotential,
    /// Risk factors.
    pub risk_factors: Vec<String>,
}

/// Estimated damage potential.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DamagePotential {
    /// Low — reconnaissance only.
    Low,
    /// Medium — credential theft, limited access.
    Medium,
    /// High — data exfiltration, lateral movement.
    High,
    /// Critical — full compromise, ransomware, destructive.
    Critical,
}

/// Recommended response action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseAction {
    /// Action priority.
    pub priority: u8,
    /// Action description.
    pub action: String,
    /// Is this automated or manual.
    pub automated: bool,
    /// MITRE D3FEND technique.
    pub d3fend_technique: Option<String>,
}

/// Determine threat level from attacker behavior.
pub fn assess_threat_level(
    attacker_count: usize,
    skill_levels: &[SkillLevel],
    intents: &[AttackIntent],
    active_sessions: usize,
) -> ThreatLevel {
    if skill_levels.iter().any(|s| *s == SkillLevel::Apt) {
        return ThreatLevel::Critical;
    }
    if intents.iter().any(|i| matches!(i, AttackIntent::Ransomware | AttackIntent::Destructive)) {
        return ThreatLevel::Red;
    }
    if intents.iter().any(|i| matches!(i, AttackIntent::DataExfiltration | AttackIntent::LateralMovement)) {
        return ThreatLevel::Orange;
    }
    if active_sessions > 0 || attacker_count > 3 {
        return ThreatLevel::Yellow;
    }
    ThreatLevel::Green
}

/// Generate recommended response actions based on attacker profile.
pub fn generate_response_actions(
    skill: &SkillLevel,
    intents: &[AttackIntent],
) -> Vec<ResponseAction> {
    let mut actions = Vec::new();

    // Always block the attacker
    actions.push(ResponseAction {
        priority: 1,
        action: "Block attacker IP addresses at firewall".to_string(),
        automated: true,
        d3fend_technique: Some("D3-NTF".to_string()),
    });

    // Rotate exposed credentials
    if intents.iter().any(|i| *i == AttackIntent::CredentialTheft) {
        actions.push(ResponseAction {
            priority: 1,
            action: "Rotate all credentials that may have been exposed".to_string(),
            automated: false,
            d3fend_technique: Some("D3-CR".to_string()),
        });
    }

    // Network isolation for lateral movement
    if intents.iter().any(|i| *i == AttackIntent::LateralMovement) {
        actions.push(ResponseAction {
            priority: 1,
            action: "Isolate affected network segments".to_string(),
            automated: true,
            d3fend_technique: Some("D3-NI".to_string()),
        });
    }

    // Increase monitoring for advanced attackers
    if *skill == SkillLevel::Advanced || *skill == SkillLevel::Apt {
        actions.push(ResponseAction {
            priority: 2,
            action: "Deploy additional honeypots in attacker's path".to_string(),
            automated: true,
            d3fend_technique: Some("D3-DE".to_string()),
        });
        actions.push(ResponseAction {
            priority: 2,
            action: "Enable enhanced logging on all critical systems".to_string(),
            automated: true,
            d3fend_technique: Some("D3-SFA".to_string()),
        });
    }

    // Incident response for destructive intent
    if intents.iter().any(|i| matches!(i, AttackIntent::Ransomware | AttackIntent::Destructive)) {
        actions.push(ResponseAction {
            priority: 0,
            action: "IMMEDIATE: Activate incident response plan, isolate all affected systems".to_string(),
            automated: false,
            d3fend_technique: None,
        });
    }

    actions.sort_by_key(|a| a.priority);
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threat_level_green() {
        let level = assess_threat_level(0, &[], &[], 0);
        assert_eq!(level, ThreatLevel::Green);
    }

    #[test]
    fn test_threat_level_critical() {
        let level = assess_threat_level(1, &[SkillLevel::Apt], &[AttackIntent::Espionage], 1);
        assert_eq!(level, ThreatLevel::Critical);
    }

    #[test]
    fn test_threat_level_red() {
        let level = assess_threat_level(1, &[SkillLevel::Advanced], &[AttackIntent::Ransomware], 1);
        assert_eq!(level, ThreatLevel::Red);
    }

    #[test]
    fn test_threat_level_orange() {
        let level = assess_threat_level(1, &[SkillLevel::Intermediate], &[AttackIntent::DataExfiltration], 1);
        assert_eq!(level, ThreatLevel::Orange);
    }

    #[test]
    fn test_response_actions() {
        let actions = generate_response_actions(
            &SkillLevel::Advanced,
            &[AttackIntent::CredentialTheft, AttackIntent::LateralMovement],
        );
        assert!(actions.len() >= 3);
        assert!(actions.iter().any(|a| a.action.contains("Block")));
        assert!(actions.iter().any(|a| a.action.contains("Rotate")));
    }

    #[test]
    fn test_ransomware_response() {
        let actions = generate_response_actions(
            &SkillLevel::Intermediate,
            &[AttackIntent::Ransomware],
        );
        assert!(actions.iter().any(|a| a.action.contains("IMMEDIATE")));
    }
}

//! Adversary emulation — simulate MITRE ATT&CK techniques to test defenses.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An emulation plan (sequence of techniques to execute).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulationPlan {
    /// Plan ID.
    pub plan_id: Uuid,
    /// Plan name (e.g., "APT29 Emulation").
    pub name: String,
    /// Description.
    pub description: String,
    /// Threat actor being emulated.
    pub threat_actor: String,
    /// Steps to execute.
    pub steps: Vec<EmulationStep>,
}

/// A single emulation step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulationStep {
    /// Step number.
    pub order: u32,
    /// MITRE ATT&CK technique ID.
    pub technique_id: String,
    /// Technique name.
    pub technique_name: String,
    /// Tactic.
    pub tactic: String,
    /// Command or action to simulate.
    pub action: String,
    /// Expected detection outcome.
    pub expected_detection: DetectionExpectation,
    /// Was this step detected by SENTINEL.
    pub actual_detected: Option<bool>,
    /// Severity if undetected.
    pub severity: u8,
}

/// Expected detection outcome.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DetectionExpectation {
    /// Should definitely be detected.
    MustDetect,
    /// Should probably be detected.
    ShouldDetect,
    /// Nice to have.
    Optional,
    /// Not expected to be detected (evasion test).
    EvasionTest,
}

/// Emulation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulationResult {
    /// Plan executed.
    pub plan_id: Uuid,
    /// Total steps.
    pub total_steps: usize,
    /// Steps detected.
    pub detected_count: usize,
    /// Steps missed.
    pub missed_count: usize,
    /// Detection rate.
    pub detection_rate: f64,
    /// Critical misses (MustDetect that were missed).
    pub critical_misses: Vec<String>,
    /// Overall grade.
    pub grade: DefenseGrade,
}

/// Defense effectiveness grade.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DefenseGrade {
    /// Excellent (>90% detection).
    Excellent,
    /// Good (70-90%).
    Good,
    /// Fair (50-70%).
    Fair,
    /// Poor (<50%).
    Poor,
    /// Critical (missed MustDetect techniques).
    Critical,
}

/// Built-in adversary emulation plans.
pub fn builtin_plans() -> Vec<EmulationPlan> {
    vec![
        EmulationPlan {
            plan_id: Uuid::now_v7(),
            name: "APT29 (Cozy Bear) Emulation".to_string(),
            description: "Russian state-sponsored threat actor techniques".to_string(),
            threat_actor: "APT29".to_string(),
            steps: vec![
                EmulationStep { order: 1, technique_id: "T1566.001".into(), technique_name: "Spearphishing Attachment".into(), tactic: "Initial Access".into(), action: "Simulate email with Office macro attachment".into(), expected_detection: DetectionExpectation::MustDetect, actual_detected: None, severity: 8 },
                EmulationStep { order: 2, technique_id: "T1059.001".into(), technique_name: "PowerShell".into(), tactic: "Execution".into(), action: "Execute encoded PowerShell command".into(), expected_detection: DetectionExpectation::MustDetect, actual_detected: None, severity: 9 },
                EmulationStep { order: 3, technique_id: "T1053.005".into(), technique_name: "Scheduled Task".into(), tactic: "Persistence".into(), action: "Create scheduled task for persistence".into(), expected_detection: DetectionExpectation::ShouldDetect, actual_detected: None, severity: 7 },
                EmulationStep { order: 4, technique_id: "T1003.001".into(), technique_name: "LSASS Memory".into(), tactic: "Credential Access".into(), action: "Attempt LSASS memory dump".into(), expected_detection: DetectionExpectation::MustDetect, actual_detected: None, severity: 10 },
                EmulationStep { order: 5, technique_id: "T1021.002".into(), technique_name: "SMB/Admin Shares".into(), tactic: "Lateral Movement".into(), action: "Access remote admin shares".into(), expected_detection: DetectionExpectation::ShouldDetect, actual_detected: None, severity: 8 },
            ],
        },
        EmulationPlan {
            plan_id: Uuid::now_v7(),
            name: "Ransomware Gang Emulation".to_string(),
            description: "Common ransomware operator techniques".to_string(),
            threat_actor: "Generic Ransomware".to_string(),
            steps: vec![
                EmulationStep { order: 1, technique_id: "T1486".into(), technique_name: "Data Encrypted for Impact".into(), tactic: "Impact".into(), action: "Simulate mass file encryption".into(), expected_detection: DetectionExpectation::MustDetect, actual_detected: None, severity: 10 },
                EmulationStep { order: 2, technique_id: "T1490".into(), technique_name: "Inhibit System Recovery".into(), tactic: "Impact".into(), action: "Delete shadow copies".into(), expected_detection: DetectionExpectation::MustDetect, actual_detected: None, severity: 10 },
                EmulationStep { order: 3, technique_id: "T1489".into(), technique_name: "Service Stop".into(), tactic: "Impact".into(), action: "Stop backup services".into(), expected_detection: DetectionExpectation::ShouldDetect, actual_detected: None, severity: 8 },
            ],
        },
    ]
}

/// Evaluate emulation results and grade defenses.
pub fn evaluate_results(steps: &[EmulationStep]) -> EmulationResult {
    let total = steps.len();
    let detected = steps.iter().filter(|s| s.actual_detected == Some(true)).count();
    let missed = total - detected;
    let rate = if total > 0 { detected as f64 / total as f64 } else { 0.0 };

    let critical_misses: Vec<String> = steps.iter()
        .filter(|s| s.expected_detection == DetectionExpectation::MustDetect && s.actual_detected != Some(true))
        .map(|s| format!("{}: {}", s.technique_id, s.technique_name))
        .collect();

    let grade = if !critical_misses.is_empty() {
        DefenseGrade::Critical
    } else if rate > 0.9 {
        DefenseGrade::Excellent
    } else if rate > 0.7 {
        DefenseGrade::Good
    } else if rate > 0.5 {
        DefenseGrade::Fair
    } else {
        DefenseGrade::Poor
    };

    EmulationResult {
        plan_id: Uuid::now_v7(), total_steps: total, detected_count: detected,
        missed_count: missed, detection_rate: rate, critical_misses, grade,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builtin_plans() {
        let plans = builtin_plans();
        assert!(plans.len() >= 2);
        assert!(plans[0].steps.len() >= 3);
    }

    #[test]
    fn test_evaluate_all_detected() {
        let steps = vec![
            EmulationStep { order: 1, technique_id: "T1059".into(), technique_name: "Command".into(), tactic: "Execution".into(), action: "test".into(), expected_detection: DetectionExpectation::MustDetect, actual_detected: Some(true), severity: 8 },
        ];
        let result = evaluate_results(&steps);
        assert_eq!(result.grade, DefenseGrade::Excellent);
        assert!(result.critical_misses.is_empty());
    }

    #[test]
    fn test_evaluate_critical_miss() {
        let steps = vec![
            EmulationStep { order: 1, technique_id: "T1003".into(), technique_name: "Credential Dump".into(), tactic: "Credential Access".into(), action: "test".into(), expected_detection: DetectionExpectation::MustDetect, actual_detected: Some(false), severity: 10 },
        ];
        let result = evaluate_results(&steps);
        assert_eq!(result.grade, DefenseGrade::Critical);
    }
}

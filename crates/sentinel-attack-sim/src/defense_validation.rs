//! Defense validation — verify that security controls are actually working.

use serde::{Deserialize, Serialize};

/// A security control to validate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityControl {
    /// Control name.
    pub name: String,
    /// Control category.
    pub category: ControlCategory,
    /// Tests to validate.
    pub tests: Vec<ControlTest>,
    /// Overall status.
    pub status: ControlStatus,
}

/// Control categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControlCategory {
    /// Prevention (blocks attacks).
    Prevention,
    /// Detection (alerts on attacks).
    Detection,
    /// Response (contains attacks).
    Response,
    /// Recovery (restores from attacks).
    Recovery,
}

/// Individual control test.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlTest {
    /// Test name.
    pub name: String,
    /// Test description.
    pub description: String,
    /// Pass/fail.
    pub passed: bool,
    /// Details.
    pub details: String,
}

/// Control status.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControlStatus {
    /// Fully operational.
    Operational,
    /// Partially operational.
    Degraded,
    /// Not working.
    Failed,
    /// Not tested.
    Unknown,
}

/// Validate a set of security controls.
pub fn validate_controls(controls: &mut [SecurityControl]) {
    for control in controls.iter_mut() {
        let total = control.tests.len();
        let passed = control.tests.iter().filter(|t| t.passed).count();
        control.status = if total == 0 {
            ControlStatus::Unknown
        } else if passed == total {
            ControlStatus::Operational
        } else if passed > 0 {
            ControlStatus::Degraded
        } else {
            ControlStatus::Failed
        };
    }
}

/// Generate a defense posture report.
pub fn defense_posture_score(controls: &[SecurityControl]) -> DefensePosture {
    let total = controls.len();
    let operational = controls.iter().filter(|c| c.status == ControlStatus::Operational).count();
    let degraded = controls.iter().filter(|c| c.status == ControlStatus::Degraded).count();
    let failed = controls.iter().filter(|c| c.status == ControlStatus::Failed).count();

    let score = if total == 0 { 0 } else {
        ((operational * 100 + degraded * 50) / total) as u32
    };

    DefensePosture { score, total_controls: total, operational, degraded, failed }
}

/// Overall defense posture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefensePosture {
    /// Score (0-100).
    pub score: u32,
    /// Total controls.
    pub total_controls: usize,
    /// Operational controls.
    pub operational: usize,
    /// Degraded controls.
    pub degraded: usize,
    /// Failed controls.
    pub failed: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_controls() {
        let mut controls = vec![SecurityControl {
            name: "Firewall".into(), category: ControlCategory::Prevention,
            tests: vec![
                ControlTest { name: "Block inbound".into(), description: "".into(), passed: true, details: "".into() },
                ControlTest { name: "Block outbound".into(), description: "".into(), passed: true, details: "".into() },
            ],
            status: ControlStatus::Unknown,
        }];
        validate_controls(&mut controls);
        assert_eq!(controls[0].status, ControlStatus::Operational);
    }

    #[test]
    fn test_posture_score() {
        let controls = vec![
            SecurityControl { name: "FW".into(), category: ControlCategory::Prevention, tests: Vec::new(), status: ControlStatus::Operational },
            SecurityControl { name: "IDS".into(), category: ControlCategory::Detection, tests: Vec::new(), status: ControlStatus::Operational },
            SecurityControl { name: "AV".into(), category: ControlCategory::Detection, tests: Vec::new(), status: ControlStatus::Failed },
        ];
        let posture = defense_posture_score(&controls);
        assert_eq!(posture.operational, 2);
        assert_eq!(posture.failed, 1);
    }
}

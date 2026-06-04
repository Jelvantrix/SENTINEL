//! DISA STIG check engine.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StigCheck {
    pub id: String, pub title: String, pub severity: StigSeverity,
    pub check_text: String, pub fix_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StigSeverity { CatI, CatII, CatIII }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StigResult {
    pub check: StigCheck, pub status: StigStatus, pub finding: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StigStatus { NotAFinding, Open, NotApplicable, NotReviewed }

pub struct StigEngine { checks: Vec<StigCheck> }

impl StigEngine {
    pub fn new() -> Self { Self { checks: Vec::new() } }
    pub fn load_checks(&mut self) {
        self.checks.push(StigCheck {
            id: "V-204392".to_string(), title: "SSH must be configured with Protocol 2".to_string(),
            severity: StigSeverity::CatI,
            check_text: "grep Protocol /etc/ssh/sshd_config".to_string(),
            fix_text: "Set Protocol 2 in sshd_config".to_string(),
        });
    }
    pub fn check_count(&self) -> usize { self.checks.len() }
}

impl Default for StigEngine { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_stig() {
        let mut engine = StigEngine::new();
        engine.load_checks();
        assert!(engine.check_count() > 0);
    }
}

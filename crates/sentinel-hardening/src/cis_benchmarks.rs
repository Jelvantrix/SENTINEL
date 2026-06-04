//! CIS Benchmark compliance scanner.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CisCheck {
    pub id: String,
    pub title: String,
    pub description: String,
    pub level: CisLevel,
    pub expected: String,
    pub check_command: Option<String>,
    pub remediation: String,
    pub scored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CisLevel { L1, L2 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CisCheckResult {
    pub check: CisCheck,
    pub status: CheckStatus,
    pub current_value: String,
    pub details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus { Pass, Fail, NotApplicable, Error }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub benchmark_name: String,
    pub total_checks: usize,
    pub passed: usize,
    pub failed: usize,
    pub not_applicable: usize,
    pub compliance_percentage: f64,
    pub results: Vec<CisCheckResult>,
}

pub struct CisBenchmarkScanner {
    checks: Vec<CisCheck>,
}

impl CisBenchmarkScanner {
    pub fn new() -> Self { Self { checks: Vec::new() } }

    pub fn load_linux_checks(&mut self) {
        let checks = vec![
            ("1.1.1", "Ensure mounting of cramfs is disabled", CisLevel::L1, "install /bin/true"),
            ("1.1.2", "Ensure /tmp is a separate partition", CisLevel::L2, "mount | grep /tmp"),
            ("1.4.1", "Ensure permissions on bootloader config", CisLevel::L1, "0600 or 0400"),
            ("2.1.1", "Ensure xinetd is not installed", CisLevel::L1, "not installed"),
            ("3.1.1", "Ensure IP forwarding is disabled", CisLevel::L1, "0"),
            ("3.2.1", "Ensure source routed packets not accepted", CisLevel::L1, "0"),
            ("4.1.1", "Ensure auditd is installed", CisLevel::L2, "installed"),
            ("5.1.1", "Ensure cron daemon is enabled", CisLevel::L1, "enabled"),
            ("5.2.1", "Ensure SSH Protocol is set to 2", CisLevel::L1, "Protocol 2"),
            ("5.2.4", "Ensure SSH X11 forwarding is disabled", CisLevel::L1, "X11Forwarding no"),
            ("5.3.1", "Ensure password creation requirements", CisLevel::L1, "minlen >= 14"),
            ("6.1.1", "Audit system file permissions", CisLevel::L2, "no unexpected permissions"),
        ];

        for (id, title, level, expected) in checks {
            self.checks.push(CisCheck {
                id: id.to_string(), title: title.to_string(),
                description: title.to_string(), level,
                expected: expected.to_string(),
                check_command: None,
                remediation: format!("Refer to CIS Benchmark for {} remediation", id),
                scored: true,
            });
        }
    }

    pub fn evaluate_check(&self, check: &CisCheck, system_value: &str) -> CisCheckResult {
        let status = if system_value.contains(&check.expected) || system_value == check.expected {
            CheckStatus::Pass
        } else { CheckStatus::Fail };

        CisCheckResult {
            check: check.clone(), status,
            current_value: system_value.to_string(), details: None,
        }
    }

    pub fn generate_report(&self, results: Vec<CisCheckResult>) -> ComplianceReport {
        let total = results.len();
        let passed = results.iter().filter(|r| r.status == CheckStatus::Pass).count();
        let failed = results.iter().filter(|r| r.status == CheckStatus::Fail).count();
        let na = results.iter().filter(|r| r.status == CheckStatus::NotApplicable).count();

        ComplianceReport {
            benchmark_name: "CIS Linux Benchmark".to_string(),
            total_checks: total, passed, failed, not_applicable: na,
            compliance_percentage: if total > 0 { passed as f64 / total as f64 * 100.0 } else { 0.0 },
            results,
        }
    }

    pub fn check_count(&self) -> usize { self.checks.len() }
}

impl Default for CisBenchmarkScanner {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cis_scanner() {
        let mut scanner = CisBenchmarkScanner::new();
        scanner.load_linux_checks();
        assert!(scanner.check_count() >= 10);
    }

    #[test]
    fn test_evaluate_check() {
        let scanner = CisBenchmarkScanner::new();
        let check = CisCheck {
            id: "test".to_string(), title: "Test".to_string(),
            description: "Test".to_string(), level: CisLevel::L1,
            expected: "0".to_string(), check_command: None,
            remediation: "Fix it".to_string(), scored: true,
        };
        let result = scanner.evaluate_check(&check, "0");
        assert_eq!(result.status, CheckStatus::Pass);
        let result = scanner.evaluate_check(&check, "1");
        assert_eq!(result.status, CheckStatus::Fail);
    }
}

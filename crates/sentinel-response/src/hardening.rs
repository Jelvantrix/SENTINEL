use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Hardening guidance engine — generates per-asset security
/// recommendations based on observed configuration and risks.
pub struct HardeningEngine;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningRecommendation {
    pub recommendation_id: Uuid,
    pub category: HardeningCategory,
    pub title: String,
    pub description: String,
    pub priority: HardeningPriority,
    pub effort: EffortLevel,
    pub risk_reduction: f64,
    pub commands: Vec<String>,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HardeningCategory {
    Authentication,
    NetworkSecurity,
    ProcessSecurity,
    FileIntegrity,
    ServiceHardening,
    Logging,
    Encryption,
    AccessControl,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum HardeningPriority {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EffortLevel {
    Minimal,
    Low,
    Medium,
    High,
}

impl HardeningEngine {
    pub fn new() -> Self {
        Self
    }

    /// Generate Linux hardening recommendations
    pub fn linux_recommendations(&self) -> Vec<HardeningRecommendation> {
        vec![
            HardeningRecommendation {
                recommendation_id: Uuid::new_v4(),
                category: HardeningCategory::Authentication,
                title: "Disable root SSH login".to_string(),
                description: "Prevent direct root login via SSH to reduce attack surface".to_string(),
                priority: HardeningPriority::Critical,
                effort: EffortLevel::Minimal,
                risk_reduction: 0.8,
                commands: vec![
                    "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config".to_string(),
                    "systemctl restart sshd".to_string(),
                ],
                references: vec!["CIS Benchmark 5.2.10".to_string()],
            },
            HardeningRecommendation {
                recommendation_id: Uuid::new_v4(),
                category: HardeningCategory::NetworkSecurity,
                title: "Enable firewall with default deny".to_string(),
                description: "Configure iptables/nftables with default deny policy".to_string(),
                priority: HardeningPriority::Critical,
                effort: EffortLevel::Low,
                risk_reduction: 0.9,
                commands: vec![
                    "iptables -P INPUT DROP".to_string(),
                    "iptables -P FORWARD DROP".to_string(),
                    "iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT".to_string(),
                ],
                references: vec!["CIS Benchmark 3.5".to_string()],
            },
            HardeningRecommendation {
                recommendation_id: Uuid::new_v4(),
                category: HardeningCategory::FileIntegrity,
                title: "Set sticky bit on world-writable directories".to_string(),
                description: "Prevent users from deleting or renaming files owned by others".to_string(),
                priority: HardeningPriority::Medium,
                effort: EffortLevel::Minimal,
                risk_reduction: 0.3,
                commands: vec![
                    "find / -type d -perm -0002 -exec chmod +t {} \\;".to_string(),
                ],
                references: vec!["CIS Benchmark 1.1.21".to_string()],
            },
            HardeningRecommendation {
                recommendation_id: Uuid::new_v4(),
                category: HardeningCategory::Logging,
                title: "Enable audit logging".to_string(),
                description: "Configure auditd for comprehensive system call auditing".to_string(),
                priority: HardeningPriority::High,
                effort: EffortLevel::Low,
                risk_reduction: 0.6,
                commands: vec![
                    "systemctl enable auditd".to_string(),
                    "systemctl start auditd".to_string(),
                ],
                references: vec!["CIS Benchmark 4.1".to_string()],
            },
        ]
    }

    /// Generate Windows hardening recommendations
    pub fn windows_recommendations(&self) -> Vec<HardeningRecommendation> {
        vec![
            HardeningRecommendation {
                recommendation_id: Uuid::new_v4(),
                category: HardeningCategory::Authentication,
                title: "Enable account lockout policy".to_string(),
                description: "Lock accounts after failed login attempts".to_string(),
                priority: HardeningPriority::Critical,
                effort: EffortLevel::Minimal,
                risk_reduction: 0.7,
                commands: vec![
                    "net accounts /lockoutthreshold:5".to_string(),
                    "net accounts /lockoutduration:30".to_string(),
                ],
                references: vec!["CIS Benchmark 1.2".to_string()],
            },
            HardeningRecommendation {
                recommendation_id: Uuid::new_v4(),
                category: HardeningCategory::Logging,
                title: "Enable PowerShell script block logging".to_string(),
                description: "Log all PowerShell script execution for forensic analysis".to_string(),
                priority: HardeningPriority::High,
                effort: EffortLevel::Low,
                risk_reduction: 0.5,
                commands: Vec::new(),
                references: vec!["CIS Benchmark 18.9.95".to_string()],
            },
        ]
    }
}

impl Default for HardeningEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linux_recommendations() {
        let engine = HardeningEngine::new();
        let recs = engine.linux_recommendations();
        assert!(recs.len() >= 4);
        assert!(recs.iter().any(|r| r.priority == HardeningPriority::Critical));
    }

    #[test]
    fn test_windows_recommendations() {
        let engine = HardeningEngine::new();
        let recs = engine.windows_recommendations();
        assert!(!recs.is_empty());
    }
}

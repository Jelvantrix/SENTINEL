use crate::behavior::BaselineModel;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Anomaly detector — compares observed events against baseline models
/// to identify deviations that may indicate security-relevant activity.
pub struct AnomalyDetector {
    min_baseline_maturity: f64,
}

/// An anomaly finding with severity and explanation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyFinding {
    pub finding_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub entity_id: Uuid,
    pub anomaly_type: AnomalyType,
    pub severity: f64,
    pub confidence: f64,
    pub description: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AnomalyType {
    UnknownProcess,
    UnknownParentChild,
    UnknownDestination,
    UnknownPort,
    UnusualLoginTime,
    UnusualLoginSource,
    HighVolumeActivity,
    FirstTimeBehavior,
    PrivilegeAnomaly,
}

impl AnomalyDetector {
    pub fn new() -> Self {
        Self {
            min_baseline_maturity: 0.3,
        }
    }

    pub fn with_min_maturity(mut self, maturity: f64) -> Self {
        self.min_baseline_maturity = maturity;
        self
    }

    /// Check a process execution against baseline
    pub fn check_process(
        &self,
        baseline: &BaselineModel,
        executable: &str,
        parent: Option<&str>,
        user: &str,
        is_elevated: bool,
    ) -> Vec<AnomalyFinding> {
        let mut findings = Vec::new();

        if baseline.maturity() < self.min_baseline_maturity {
            return findings;
        }

        if !baseline.is_known_process(executable) {
            findings.push(AnomalyFinding {
                finding_id: Uuid::new_v4(),
                timestamp: Utc::now(),
                entity_id: baseline.entity_id,
                anomaly_type: AnomalyType::UnknownProcess,
                severity: 6.0,
                confidence: baseline.maturity(),
                description: format!(
                    "Unknown process '{}' not seen in {} days of baseline",
                    executable, baseline.observation_days
                ),
                evidence: vec![format!("Executable: {}", executable)],
            });
        }

        if let Some(parent_exe) = parent {
            if !baseline.is_known_parent_child(parent_exe, executable) {
                let severity = if is_elevated { 8.0 } else { 7.0 };
                findings.push(AnomalyFinding {
                    finding_id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    entity_id: baseline.entity_id,
                    anomaly_type: AnomalyType::UnknownParentChild,
                    severity,
                    confidence: baseline.maturity(),
                    description: format!(
                        "Unknown parent-child: '{}' spawned by '{}' — never observed in baseline",
                        executable, parent_exe
                    ),
                    evidence: vec![
                        format!("Parent: {}", parent_exe),
                        format!("Child: {}", executable),
                        format!("User: {}", user),
                    ],
                });
            }
        }

        if is_elevated {
            let known_users = baseline
                .process_baseline
                .executable_users
                .get(executable);
            let user_has_run = known_users
                .map(|users| users.contains(&user.to_string()))
                .unwrap_or(false);
            if !user_has_run && baseline.is_known_process(executable) {
                findings.push(AnomalyFinding {
                    finding_id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    entity_id: baseline.entity_id,
                    anomaly_type: AnomalyType::PrivilegeAnomaly,
                    severity: 7.0,
                    confidence: baseline.maturity(),
                    description: format!(
                        "Elevated execution of '{}' by user '{}' — user not seen running this process",
                        executable, user
                    ),
                    evidence: vec![
                        format!("Executable: {}", executable),
                        format!("User: {}", user),
                        "is_elevated: true".to_string(),
                    ],
                });
            }
        }

        findings
    }

    /// Check a network connection against baseline
    pub fn check_connection(
        &self,
        baseline: &BaselineModel,
        dst_ip: &str,
        dst_port: u16,
        dns: Option<&str>,
    ) -> Vec<AnomalyFinding> {
        let mut findings = Vec::new();

        if baseline.maturity() < self.min_baseline_maturity {
            return findings;
        }

        if !baseline.is_known_destination(dst_ip) {
            findings.push(AnomalyFinding {
                finding_id: Uuid::new_v4(),
                timestamp: Utc::now(),
                entity_id: baseline.entity_id,
                anomaly_type: AnomalyType::UnknownDestination,
                severity: 5.0,
                confidence: baseline.maturity(),
                description: format!(
                    "Connection to unknown destination '{}' ({})",
                    dst_ip,
                    dns.unwrap_or("no DNS")
                ),
                evidence: vec![
                    format!("Destination: {}:{}", dst_ip, dst_port),
                    format!("DNS: {}", dns.unwrap_or("N/A")),
                ],
            });
        }

        if !baseline.is_known_port(dst_port) {
            findings.push(AnomalyFinding {
                finding_id: Uuid::new_v4(),
                timestamp: Utc::now(),
                entity_id: baseline.entity_id,
                anomaly_type: AnomalyType::UnknownPort,
                severity: 4.0,
                confidence: baseline.maturity(),
                description: format!(
                    "Connection to unknown port {} on {}",
                    dst_port, dst_ip
                ),
                evidence: vec![format!("Port: {}", dst_port)],
            });
        }

        findings
    }

    /// Check a login event against baseline
    pub fn check_login(
        &self,
        baseline: &BaselineModel,
        source: &str,
        hour: u32,
    ) -> Vec<AnomalyFinding> {
        let mut findings = Vec::new();

        if baseline.maturity() < self.min_baseline_maturity {
            return findings;
        }

        if !baseline.auth_baseline.known_sources.contains_key(source) {
            findings.push(AnomalyFinding {
                finding_id: Uuid::new_v4(),
                timestamp: Utc::now(),
                entity_id: baseline.entity_id,
                anomaly_type: AnomalyType::UnusualLoginSource,
                severity: 6.0,
                confidence: baseline.maturity(),
                description: format!(
                    "Login from unknown source '{}' — not seen in baseline",
                    source
                ),
                evidence: vec![format!("Source: {}", source)],
            });
        }

        if hour < 24 {
            let hour_idx = hour as usize;
            if baseline.auth_baseline.login_hours[hour_idx] == 0 {
                findings.push(AnomalyFinding {
                    finding_id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    entity_id: baseline.entity_id,
                    anomaly_type: AnomalyType::UnusualLoginTime,
                    severity: 5.0,
                    confidence: baseline.maturity(),
                    description: format!(
                        "Login at hour {} — no baseline logins at this hour",
                        hour
                    ),
                    evidence: vec![format!("Login hour: {}", hour)],
                });
            }
        }

        findings
    }
}

impl Default for AnomalyDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavior::BaselineEntityType;

    fn make_mature_baseline() -> BaselineModel {
        let mut model = BaselineModel::new(Uuid::new_v4(), BaselineEntityType::Asset);
        model.observation_days = 30;
        model.observe_process("/usr/bin/bash", None, "root", Utc::now());
        model.observe_process("/usr/bin/ls", Some("/usr/bin/bash"), "root", Utc::now());
        model.observe_connection("93.184.216.34", 443, Some("example.com"));
        model.observe_login("192.168.1.100", "password", Utc::now());
        model
    }

    #[test]
    fn test_unknown_process_anomaly() {
        let baseline = make_mature_baseline();
        let detector = AnomalyDetector::new();

        let findings = detector.check_process(&baseline, "/tmp/malware", None, "root", false);
        assert!(!findings.is_empty());
        assert_eq!(findings[0].anomaly_type, AnomalyType::UnknownProcess);
    }

    #[test]
    fn test_known_process_no_anomaly() {
        let baseline = make_mature_baseline();
        let detector = AnomalyDetector::new();

        let findings = detector.check_process(&baseline, "/usr/bin/bash", None, "root", false);
        assert!(findings.is_empty());
    }

    #[test]
    fn test_unknown_parent_child() {
        let baseline = make_mature_baseline();
        let detector = AnomalyDetector::new();

        let findings = detector.check_process(
            &baseline,
            "/usr/bin/curl",
            Some("/usr/bin/bash"),
            "root",
            false,
        );
        assert!(findings.iter().any(|f| f.anomaly_type == AnomalyType::UnknownParentChild));
    }

    #[test]
    fn test_unknown_destination() {
        let baseline = make_mature_baseline();
        let detector = AnomalyDetector::new();

        let findings = detector.check_connection(&baseline, "10.10.10.10", 4444, None);
        assert!(findings.iter().any(|f| f.anomaly_type == AnomalyType::UnknownDestination));
    }
}

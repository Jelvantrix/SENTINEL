//! MITRE ATT&CK knowledge base — technique database, coverage analysis, gap detection.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Technique {
    pub id: String,
    pub name: String,
    pub description: String,
    pub tactic: Vec<String>,
    pub platforms: Vec<String>,
    pub data_sources: Vec<String>,
    pub sub_techniques: Vec<String>,
    pub detection: Option<String>,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageMatrix {
    pub total_techniques: usize,
    pub covered_techniques: usize,
    pub coverage_percentage: f64,
    pub by_tactic: HashMap<String, TacticCoverage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TacticCoverage {
    pub tactic_name: String,
    pub total: usize,
    pub covered: usize,
    pub percentage: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UncoveredTechnique {
    pub technique: Technique,
    pub priority: CoveragePriority,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CoveragePriority { Critical, High, Medium, Low }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationGuide {
    pub technique_id: String,
    pub technique_name: String,
    pub what_to_look_for: Vec<String>,
    pub data_sources_needed: Vec<String>,
    pub related_techniques: Vec<String>,
    pub next_tactics: Vec<String>,
}

/// DetectionRule reference for coverage analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRuleRef {
    pub rule_id: String,
    pub name: String,
    pub technique_ids: Vec<String>,
}

/// MITRE ATT&CK knowledge base.
pub struct MitreAttackKnowledge {
    techniques: HashMap<String, Technique>,
    tactics: Vec<String>,
}

impl MitreAttackKnowledge {
    pub fn new() -> Self {
        Self {
            techniques: HashMap::new(),
            tactics: vec![
                "reconnaissance".into(), "resource-development".into(),
                "initial-access".into(), "execution".into(), "persistence".into(),
                "privilege-escalation".into(), "defense-evasion".into(),
                "credential-access".into(), "discovery".into(), "lateral-movement".into(),
                "collection".into(), "command-and-control".into(), "exfiltration".into(),
                "impact".into(),
            ],
        }
    }

    /// Load built-in technique database.
    pub fn load_builtin(&mut self) {
        let builtins = vec![
            ("T1059", "Command and Scripting Interpreter", &["execution"][..]),
            ("T1059.001", "PowerShell", &["execution"]),
            ("T1059.003", "Windows Command Shell", &["execution"]),
            ("T1059.004", "Unix Shell", &["execution"]),
            ("T1053", "Scheduled Task/Job", &["execution", "persistence", "privilege-escalation"]),
            ("T1053.005", "Scheduled Task", &["execution", "persistence"]),
            ("T1078", "Valid Accounts", &["defense-evasion", "persistence", "initial-access"]),
            ("T1548", "Abuse Elevation Control Mechanism", &["privilege-escalation", "defense-evasion"]),
            ("T1548.001", "Setuid and Setgid", &["privilege-escalation"]),
            ("T1548.002", "Bypass User Account Control", &["privilege-escalation"]),
            ("T1547", "Boot or Logon Autostart Execution", &["persistence", "privilege-escalation"]),
            ("T1547.001", "Registry Run Keys", &["persistence"]),
            ("T1547.004", "Winlogon Helper DLL", &["persistence"]),
            ("T1071", "Application Layer Protocol", &["command-and-control"]),
            ("T1071.001", "Web Protocols", &["command-and-control"]),
            ("T1071.004", "DNS", &["command-and-control"]),
            ("T1105", "Ingress Tool Transfer", &["command-and-control"]),
            ("T1486", "Data Encrypted for Impact", &["impact"]),
            ("T1490", "Inhibit System Recovery", &["impact"]),
            ("T1003", "OS Credential Dumping", &["credential-access"]),
            ("T1003.001", "LSASS Memory", &["credential-access"]),
            ("T1558", "Steal or Forge Kerberos Tickets", &["credential-access"]),
            ("T1558.003", "Kerberoasting", &["credential-access"]),
            ("T1046", "Network Service Discovery", &["discovery"]),
            ("T1021", "Remote Services", &["lateral-movement"]),
            ("T1021.001", "Remote Desktop Protocol", &["lateral-movement"]),
            ("T1021.002", "SMB/Windows Admin Shares", &["lateral-movement"]),
            ("T1560", "Archive Collected Data", &["collection"]),
            ("T1048", "Exfiltration Over Alternative Protocol", &["exfiltration"]),
            ("T1566", "Phishing", &["initial-access"]),
            ("T1566.001", "Spearphishing Attachment", &["initial-access"]),
            ("T1204", "User Execution", &["execution"]),
            ("T1070", "Indicator Removal", &["defense-evasion"]),
            ("T1070.001", "Clear Windows Event Logs", &["defense-evasion"]),
            ("T1070.003", "Clear Command History", &["defense-evasion"]),
            ("T1055", "Process Injection", &["defense-evasion", "privilege-escalation"]),
            ("T1218", "System Binary Proxy Execution", &["defense-evasion"]),
        ];

        for (id, name, tactics) in builtins {
            self.techniques.insert(id.to_string(), Technique {
                id: id.to_string(),
                name: name.to_string(),
                description: format!("ATT&CK technique: {}", name),
                tactic: tactics.iter().map(|t| t.to_string()).collect(),
                platforms: vec!["Windows".into(), "Linux".into(), "macOS".into()],
                data_sources: Vec::new(),
                sub_techniques: Vec::new(),
                detection: None,
                url: format!("https://attack.mitre.org/techniques/{}/", id.replace('.', "/")),
            });
        }
    }

    /// Get technique details by ID.
    pub fn technique_details(&self, id: &str) -> Option<&Technique> {
        self.techniques.get(id)
    }

    /// Get all techniques for a tactic.
    pub fn tactic_techniques(&self, tactic: &str) -> Vec<&Technique> {
        self.techniques.values()
            .filter(|t| t.tactic.iter().any(|ta| ta == tactic))
            .collect()
    }

    /// Compute coverage matrix against detection rules.
    pub fn coverage_matrix(&self, rules: &[DetectionRuleRef]) -> CoverageMatrix {
        let covered_ids: HashSet<&str> = rules.iter()
            .flat_map(|r| r.technique_ids.iter().map(|s| s.as_str()))
            .collect();

        let mut by_tactic = HashMap::new();
        for tactic in &self.tactics {
            let tactic_techs = self.tactic_techniques(tactic);
            let total = tactic_techs.len();
            let covered = tactic_techs.iter().filter(|t| covered_ids.contains(t.id.as_str())).count();
            by_tactic.insert(tactic.clone(), TacticCoverage {
                tactic_name: tactic.clone(),
                total,
                covered,
                percentage: if total > 0 { covered as f64 / total as f64 * 100.0 } else { 0.0 },
            });
        }

        let total = self.techniques.len();
        let covered = self.techniques.keys().filter(|id| covered_ids.contains(id.as_str())).count();

        CoverageMatrix {
            total_techniques: total,
            covered_techniques: covered,
            coverage_percentage: if total > 0 { covered as f64 / total as f64 * 100.0 } else { 0.0 },
            by_tactic,
        }
    }

    /// Gap analysis — find uncovered techniques.
    pub fn gap_analysis(&self, rules: &[DetectionRuleRef]) -> Vec<UncoveredTechnique> {
        let covered_ids: HashSet<&str> = rules.iter()
            .flat_map(|r| r.technique_ids.iter().map(|s| s.as_str()))
            .collect();

        self.techniques.values()
            .filter(|t| !covered_ids.contains(t.id.as_str()))
            .map(|t| {
                let priority = if t.tactic.iter().any(|ta| ["initial-access", "execution", "credential-access", "impact"].contains(&ta.as_str())) {
                    CoveragePriority::High
                } else { CoveragePriority::Medium };
                UncoveredTechnique {
                    technique: t.clone(),
                    priority,
                    reason: format!("No detection rules cover {}", t.id),
                }
            })
            .collect()
    }

    /// Investigation guidance for a technique.
    pub fn investigation_guidance(&self, technique_id: &str) -> Option<InvestigationGuide> {
        let technique = self.techniques.get(technique_id)?;
        let next_tactics: Vec<String> = technique.tactic.iter()
            .filter_map(|t| {
                let idx = self.tactics.iter().position(|ta| ta == t)?;
                self.tactics.get(idx + 1).cloned()
            })
            .collect();

        Some(InvestigationGuide {
            technique_id: technique.id.clone(),
            technique_name: technique.name.clone(),
            what_to_look_for: vec![
                format!("Process events related to {}", technique.name),
                "Unusual command line arguments".to_string(),
                "Network connections to suspicious destinations".to_string(),
            ],
            data_sources_needed: technique.data_sources.clone(),
            related_techniques: technique.sub_techniques.clone(),
            next_tactics,
        })
    }

    /// Get total technique count.
    pub fn technique_count(&self) -> usize { self.techniques.len() }
}

impl Default for MitreAttackKnowledge {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_builtin() {
        let mut kb = MitreAttackKnowledge::new();
        kb.load_builtin();
        assert!(kb.technique_count() > 20);
        assert!(kb.technique_details("T1059").is_some());
    }

    #[test]
    fn test_tactic_techniques() {
        let mut kb = MitreAttackKnowledge::new();
        kb.load_builtin();
        let exec_techs = kb.tactic_techniques("execution");
        assert!(!exec_techs.is_empty());
    }

    #[test]
    fn test_coverage_matrix() {
        let mut kb = MitreAttackKnowledge::new();
        kb.load_builtin();
        let rules = vec![DetectionRuleRef {
            rule_id: "R1".to_string(), name: "Test".to_string(),
            technique_ids: vec!["T1059".to_string(), "T1078".to_string()],
        }];
        let matrix = kb.coverage_matrix(&rules);
        assert_eq!(matrix.covered_techniques, 2);
        assert!(matrix.coverage_percentage > 0.0);
    }

    #[test]
    fn test_gap_analysis() {
        let mut kb = MitreAttackKnowledge::new();
        kb.load_builtin();
        let rules = vec![DetectionRuleRef {
            rule_id: "R1".to_string(), name: "Test".to_string(),
            technique_ids: vec!["T1059".to_string()],
        }];
        let gaps = kb.gap_analysis(&rules);
        assert!(!gaps.is_empty());
        assert!(gaps.len() < kb.technique_count());
    }

    #[test]
    fn test_investigation_guidance() {
        let mut kb = MitreAttackKnowledge::new();
        kb.load_builtin();
        let guide = kb.investigation_guidance("T1059");
        assert!(guide.is_some());
        assert_eq!(guide.unwrap().technique_name, "Command and Scripting Interpreter");
    }
}

//! Automatic detection rule generation from observed attack patterns.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Automatically generated detection rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoRule {
    /// Rule ID.
    pub rule_id: Uuid,
    /// Rule name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Detection patterns.
    pub patterns: Vec<DetectionPattern>,
    /// Confidence in the rule (0-1).
    pub confidence: f64,
    /// Source of rule generation.
    pub source: RuleSource,
    /// Estimated false positive rate.
    pub estimated_fpr: f64,
    /// MITRE ATT&CK techniques covered.
    pub mitre_techniques: Vec<String>,
}

/// A detection pattern within an auto-rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionPattern {
    /// Field to match.
    pub field: String,
    /// Match type.
    pub match_type: MatchType,
    /// Value(s) to match.
    pub values: Vec<String>,
}

/// Pattern match types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MatchType {
    /// Exact match.
    Exact,
    /// Contains substring.
    Contains,
    /// Starts with.
    StartsWith,
    /// Regex match.
    Regex,
    /// Threshold (numeric).
    Threshold,
}

/// Source of rule generation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleSource {
    /// Generated from honeypot interactions.
    HoneypotBehavior,
    /// Generated from anomaly detection.
    AnomalyPattern,
    /// Generated from attack simulation.
    AttackSimulation,
    /// Generated from threat intelligence.
    ThreatIntelligence,
    /// Generated from manual analysis.
    ManualAnalysis,
}

/// Auto rule generator.
pub struct RuleGenerator {
    min_observations: usize,
    max_fpr: f64,
}

impl RuleGenerator {
    /// Create a new rule generator.
    pub fn new(min_observations: usize, max_fpr: f64) -> Self {
        Self { min_observations, max_fpr }
    }

    /// Generate rules from observed command patterns.
    pub fn from_commands(&self, commands: &[&str]) -> Vec<AutoRule> {
        if commands.len() < self.min_observations { return Vec::new(); }

        let mut rules = Vec::new();
        let mut command_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for cmd in commands {
            let base = cmd.split_whitespace().next().unwrap_or("").to_lowercase();
            *command_counts.entry(base).or_default() += 1;
        }

        for (cmd, count) in &command_counts {
            if *count >= self.min_observations && !cmd.is_empty() {
                rules.push(AutoRule {
                    rule_id: Uuid::now_v7(),
                    name: format!("Auto: Repeated use of {cmd}"),
                    description: format!("Detected {count} uses of '{cmd}' — possible automated attack tool"),
                    patterns: vec![DetectionPattern {
                        field: "process.executable".to_string(),
                        match_type: MatchType::Contains,
                        values: vec![cmd.clone()],
                    }],
                    confidence: (0.5 + (*count as f64 * 0.05)).min(0.9),
                    source: RuleSource::HoneypotBehavior,
                    estimated_fpr: self.max_fpr,
                    mitre_techniques: Vec::new(),
                });
            }
        }
        rules
    }

    /// Generate rules from observed network patterns.
    pub fn from_network_patterns(&self, destinations: &[(&str, u16)]) -> Vec<AutoRule> {
        if destinations.len() < self.min_observations { return Vec::new(); }

        let mut port_counts: std::collections::HashMap<u16, usize> = std::collections::HashMap::new();
        for (_, port) in destinations {
            *port_counts.entry(*port).or_default() += 1;
        }

        let mut rules = Vec::new();
        for (port, count) in &port_counts {
            if *count >= self.min_observations {
                rules.push(AutoRule {
                    rule_id: Uuid::now_v7(),
                    name: format!("Auto: Frequent connections to port {port}"),
                    description: format!("{count} connections to port {port} detected"),
                    patterns: vec![DetectionPattern {
                        field: "network.dest_port".to_string(),
                        match_type: MatchType::Exact,
                        values: vec![port.to_string()],
                    }],
                    confidence: 0.6,
                    source: RuleSource::AnomalyPattern,
                    estimated_fpr: self.max_fpr,
                    mitre_techniques: Vec::new(),
                });
            }
        }
        rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_from_commands() {
        let gen = RuleGenerator::new(3, 0.1);
        let cmds = vec!["nmap -sS 10.0.0.1", "nmap -sS 10.0.0.2", "nmap -sS 10.0.0.3", "whoami", "ls"];
        let rules = gen.from_commands(&cmds);
        assert!(rules.iter().any(|r| r.name.contains("nmap")));
    }

    #[test]
    fn test_insufficient_data() {
        let gen = RuleGenerator::new(10, 0.1);
        let cmds = vec!["whoami"];
        let rules = gen.from_commands(&cmds);
        assert!(rules.is_empty());
    }

    #[test]
    fn test_network_patterns() {
        let gen = RuleGenerator::new(3, 0.1);
        let dests = vec![("1.2.3.4", 4444), ("5.6.7.8", 4444), ("9.10.11.12", 4444)];
        let rules = gen.from_network_patterns(&dests);
        assert!(!rules.is_empty());
    }
}

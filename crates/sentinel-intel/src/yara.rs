//! YARA rule engine — file and memory scanning against YARA rules.
//! Uses pattern matching for malware detection, all local, no cloud.

use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::path::PathBuf;

/// A compiled YARA rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraRule {
    pub name: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub tags: Vec<String>,
    pub severity: YaraSeverity,
    pub strings: Vec<YaraString>,
    pub condition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum YaraSeverity { Critical, High, Medium, Low, Info }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraString {
    pub identifier: String,
    pub value: Vec<u8>,
    pub is_hex: bool,
    pub is_wide: bool,
    pub nocase: bool,
}

/// YARA scan match result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule_name: String,
    pub file_path: Option<PathBuf>,
    pub matched_strings: Vec<StringMatch>,
    pub severity: YaraSeverity,
    pub scan_time_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringMatch {
    pub identifier: String,
    pub offset: usize,
    pub length: usize,
}

/// YARA scanning engine.
pub struct YaraEngine {
    rules: Vec<YaraRule>,
}

impl YaraEngine {
    pub fn new() -> Self { Self { rules: Vec::new() } }

    /// Load rules from YARA rule text format.
    pub fn load_rules_from_text(&mut self, text: &str) -> crate::Result<usize> {
        let mut count = 0;
        let mut current_name = String::new();
        let mut current_strings = Vec::new();
        let mut current_condition = String::new();
        let mut in_rule = false;
        let mut in_strings = false;
        let mut in_condition = false;
        let mut tags = Vec::new();

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("rule ") {
                in_rule = true;
                let name_part = trimmed.strip_prefix("rule ").unwrap_or("");
                let name_end = name_part.find(|c: char| c == '{' || c == ':' || c.is_whitespace())
                    .unwrap_or(name_part.len());
                current_name = name_part[..name_end].trim().to_string();
                current_strings.clear();
                current_condition.clear();
                tags.clear();
            } else if trimmed == "strings:" && in_rule {
                in_strings = true;
                in_condition = false;
            } else if trimmed == "condition:" && in_rule {
                in_condition = true;
                in_strings = false;
            } else if trimmed == "}" && in_rule {
                self.rules.push(YaraRule {
                    name: current_name.clone(),
                    description: None,
                    author: None,
                    tags: tags.clone(),
                    severity: YaraSeverity::Medium,
                    strings: current_strings.clone(),
                    condition: current_condition.trim().to_string(),
                });
                in_rule = false;
                in_strings = false;
                in_condition = false;
                count += 1;
            } else if in_strings && trimmed.starts_with('$') {
                if let Some((ident, value)) = parse_yara_string(trimmed) {
                    current_strings.push(YaraString {
                        identifier: ident,
                        value: value.into_bytes(),
                        is_hex: trimmed.contains('{'),
                        is_wide: trimmed.contains("wide"),
                        nocase: trimmed.contains("nocase"),
                    });
                }
            } else if in_condition {
                current_condition.push_str(trimmed);
                current_condition.push(' ');
            }
        }
        Ok(count)
    }

    /// Scan bytes against all loaded rules.
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraMatch> {
        let start = std::time::Instant::now();
        let mut matches = Vec::new();

        for rule in &self.rules {
            let mut matched_strings = Vec::new();
            for yara_str in &rule.strings {
                // Simple byte pattern matching
                let pattern = &yara_str.value;
                if pattern.is_empty() { continue; }
                for i in 0..data.len().saturating_sub(pattern.len()) {
                    let candidate = &data[i..i + pattern.len()];
                    let matches_pattern = if yara_str.nocase {
                        candidate.iter().zip(pattern.iter())
                            .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
                    } else {
                        candidate == pattern.as_slice()
                    };
                    if matches_pattern {
                        matched_strings.push(StringMatch {
                            identifier: yara_str.identifier.clone(),
                            offset: i,
                            length: pattern.len(),
                        });
                    }
                }
            }
            if !matched_strings.is_empty() {
                matches.push(YaraMatch {
                    rule_name: rule.name.clone(),
                    file_path: None,
                    matched_strings,
                    severity: rule.severity.clone(),
                    scan_time_ms: start.elapsed().as_millis() as u64,
                });
            }
        }
        matches
    }

    /// Get number of loaded rules.
    pub fn rule_count(&self) -> usize { self.rules.len() }
}

impl Default for YaraEngine {
    fn default() -> Self { Self::new() }
}

fn parse_yara_string(line: &str) -> Option<(String, String)> {
    let eq_pos = line.find('=')?;
    let ident = line[..eq_pos].trim().to_string();
    let value_part = line[eq_pos + 1..].trim().trim_matches('"');
    Some((ident, value_part.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_bytes() {
        let mut engine = YaraEngine::new();
        engine.rules.push(YaraRule {
            name: "test_rule".to_string(),
            description: None, author: None,
            tags: Vec::new(),
            severity: YaraSeverity::High,
            strings: vec![YaraString {
                identifier: "$s1".to_string(),
                value: b"malware".to_vec(),
                is_hex: false, is_wide: false, nocase: false,
            }],
            condition: "any of them".to_string(),
        });

        let data = b"this file contains malware signature";
        let results = engine.scan_bytes(data);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rule_name, "test_rule");

        let clean = b"this file is totally clean";
        assert!(engine.scan_bytes(clean).is_empty());
    }

    #[test]
    fn test_load_rules() {
        let mut engine = YaraEngine::new();
        let rule_text = r#"
rule TestRule {
    strings:
        $s1 = "evil_string"
    condition:
        $s1
}
"#;
        let count = engine.load_rules_from_text(rule_text).unwrap();
        assert_eq!(count, 1);
        assert_eq!(engine.rule_count(), 1);
    }

    #[test]
    fn test_nocase_match() {
        let mut engine = YaraEngine::new();
        engine.rules.push(YaraRule {
            name: "nocase_test".to_string(),
            description: None, author: None,
            tags: Vec::new(),
            severity: YaraSeverity::Medium,
            strings: vec![YaraString {
                identifier: "$s1".to_string(),
                value: b"payload".to_vec(),
                is_hex: false, is_wide: false, nocase: true,
            }],
            condition: "$s1".to_string(),
        });
        assert!(!engine.scan_bytes(b"PAYLOAD detected").is_empty());
    }
}

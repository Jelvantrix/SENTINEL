use crate::{RuleError, Result};
use crate::types::{RuleCondition, ConditionOperator};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Sigma rule compatibility layer — imports Sigma YAML rules into
/// SENTINEL's native detection rule format.
pub struct SigmaImporter;

/// Imported Sigma rule in SENTINEL-native format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedSigmaRule {
    pub rule_id: String,
    pub name: String,
    pub description: String,
    pub severity: u8,
    pub confidence: f64,
    pub event_type_filter: Option<String>,
    pub conditions: Vec<RuleCondition>,
    pub tags: Vec<String>,
    pub enabled: bool,
    pub author: String,
    pub references: Vec<String>,
    pub false_positive_notes: String,
}

/// Sigma rule structure (subset of fields we support)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaRule {
    pub title: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub logsource: SigmaLogSource,
    pub detection: SigmaDetection,
    #[serde(default = "default_level")]
    pub level: String,
    #[serde(default)]
    pub falsepositives: Vec<String>,
}

fn default_level() -> String {
    "medium".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaLogSource {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaDetection {
    #[serde(default)]
    pub selection: Option<Value>,
    #[serde(default)]
    pub filter: Option<Value>,
    #[serde(default)]
    pub condition: Option<String>,
}

impl SigmaImporter {
    pub fn new() -> Self {
        Self
    }

    /// Convert a Sigma rule to a SENTINEL detection rule
    pub fn convert(&self, sigma: &SigmaRule) -> Result<ImportedSigmaRule> {
        let severity = self.level_to_severity(&sigma.level);

        let mut conditions = Vec::new();

        if let Some(ref selection) = sigma.detection.selection {
            conditions.extend(self.extract_conditions(selection));
        }

        Ok(ImportedSigmaRule {
            rule_id: sigma.id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            name: sigma.title.clone(),
            description: sigma.description.clone().unwrap_or_default(),
            severity,
            confidence: 0.8,
            event_type_filter: self.logsource_to_event_type(&sigma.logsource),
            conditions,
            tags: sigma.tags.clone(),
            enabled: true,
            author: sigma.author.clone().unwrap_or_else(|| "Sigma".to_string()),
            references: sigma.references.clone(),
            false_positive_notes: sigma.falsepositives.join("; "),
        })
    }

    /// Parse a Sigma YAML string (simplified — expects JSON-compatible YAML)
    pub fn parse_yaml(&self, yaml_str: &str) -> Result<SigmaRule> {
        // Since we don't want to add a full YAML parser dependency,
        // we support YAML that's been pre-converted to JSON.
        // For native YAML, the caller should use serde_yaml externally.
        serde_json::from_str(yaml_str)
            .map_err(|e| RuleError::Parse(format!("Failed to parse Sigma rule: {}", e)))
    }

    fn level_to_severity(&self, level: &str) -> u8 {
        match level.to_lowercase().as_str() {
            "critical" => 10,
            "high" => 8,
            "medium" => 5,
            "low" => 3,
            "informational" | "info" => 1,
            _ => 5,
        }
    }

    fn logsource_to_event_type(&self, logsource: &SigmaLogSource) -> Option<String> {
        match (logsource.category.as_deref(), logsource.product.as_deref()) {
            (Some("process_creation"), _) => Some("process.start".to_string()),
            (Some("file_event"), _) | (Some("file_access"), _) => Some("file.create".to_string()),
            (Some("network_connection"), _) => Some("network.connect".to_string()),
            (Some("dns_query"), _) => Some("network.dns".to_string()),
            (Some("registry_event"), _) | (Some("registry_set"), _) => Some("config.change".to_string()),
            (_, Some("windows")) => None, // All Windows events
            (_, Some("linux")) => None,
            _ => None,
        }
    }

    fn extract_conditions(&self, value: &Value) -> Vec<RuleCondition> {
        let mut conditions = Vec::new();

        if let Some(obj) = value.as_object() {
            for (field, val) in obj {
                match val {
                    Value::String(s) => {
                        conditions.push(RuleCondition {
                            field: field.clone(),
                            operator: ConditionOperator::Equals,
                            value: s.clone(),
                        });
                    }
                    Value::Array(arr) => {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                conditions.push(RuleCondition {
                                    field: field.clone(),
                                    operator: ConditionOperator::Contains,
                                    value: s.to_string(),
                                });
                            }
                        }
                    }
                    Value::Object(nested) => {
                        for (modifier, mod_val) in nested {
                            let op = match modifier.as_str() {
                                "endswith" => ConditionOperator::EndsWith,
                                "startswith" => ConditionOperator::StartsWith,
                                "contains" => ConditionOperator::Contains,
                                "re" | "regex" => ConditionOperator::Regex,
                                _ => ConditionOperator::Equals,
                            };

                            if let Some(arr) = mod_val.as_array() {
                                for item in arr {
                                    if let Some(s) = item.as_str() {
                                        conditions.push(RuleCondition {
                                            field: field.clone(),
                                            operator: op.clone(),
                                            value: s.to_string(),
                                        });
                                    }
                                }
                            } else if let Some(s) = mod_val.as_str() {
                                conditions.push(RuleCondition {
                                    field: field.clone(),
                                    operator: op,
                                    value: s.to_string(),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        conditions
    }
}

impl Default for SigmaImporter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sigma_conversion() {
        let sigma_json = r#"{
            "title": "PowerShell Execution via Office",
            "id": "sigma-001",
            "level": "high",
            "logsource": {
                "category": "process_creation",
                "product": "windows"
            },
            "detection": {
                "selection": {
                    "process.executable": {
                        "endswith": ["powershell.exe", "cmd.exe"]
                    },
                    "process.parent_executable": {
                        "contains": ["winword.exe", "excel.exe"]
                    }
                },
                "condition": "selection"
            },
            "tags": ["attack.execution"],
            "falsepositives": ["Developer environments"]
        }"#;

        let importer = SigmaImporter::new();
        let sigma: SigmaRule = serde_json::from_str(sigma_json).unwrap();
        let rule = importer.convert(&sigma).unwrap();

        assert_eq!(rule.name, "PowerShell Execution via Office");
        assert_eq!(rule.severity, 8);
        assert!(!rule.conditions.is_empty());
    }

    #[test]
    fn test_level_conversion() {
        let importer = SigmaImporter::new();
        assert_eq!(importer.level_to_severity("critical"), 10);
        assert_eq!(importer.level_to_severity("high"), 8);
        assert_eq!(importer.level_to_severity("medium"), 5);
        assert_eq!(importer.level_to_severity("low"), 3);
    }
}

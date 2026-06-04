//! Network policy validation.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule { pub src: String, pub dst: String, pub port: u16, pub action: PolicyAction }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction { Allow, Deny }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub src: String, pub dst: String, pub port: u16,
    pub expected_action: PolicyAction, pub actual: String,
}

pub struct PolicyValidator { rules: Vec<PolicyRule> }

impl PolicyValidator {
    pub fn new() -> Self { Self { rules: Vec::new() } }
    pub fn add_rule(&mut self, rule: PolicyRule) { self.rules.push(rule); }

    pub fn validate_flow(&self, src: &str, dst: &str, port: u16) -> Option<PolicyViolation> {
        for rule in &self.rules {
            if (rule.src == src || rule.src == "*") && (rule.dst == dst || rule.dst == "*") && rule.port == port {
                if rule.action == PolicyAction::Deny {
                    return Some(PolicyViolation {
                        src: src.to_string(), dst: dst.to_string(), port,
                        expected_action: PolicyAction::Deny, actual: "observed flow".to_string(),
                    });
                }
            }
        }
        None
    }
}

impl Default for PolicyValidator { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_policy_validation() {
        let mut validator = PolicyValidator::new();
        validator.add_rule(PolicyRule { src: "10.0.0.1".to_string(), dst: "10.0.0.2".to_string(), port: 22, action: PolicyAction::Deny });
        let violation = validator.validate_flow("10.0.0.1", "10.0.0.2", 22);
        assert!(violation.is_some());
        assert!(validator.validate_flow("10.0.0.1", "10.0.0.3", 22).is_none());
    }
}

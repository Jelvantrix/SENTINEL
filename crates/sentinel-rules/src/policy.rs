use crate::types::{Policy, PolicyType, PolicyAction, RuleCondition, ConditionOperator};
use serde_json::Value;

/// Policy engine — evaluates security policies against events and entities.
pub struct PolicyEngine {
    policies: Vec<Policy>,
}

/// Result of a policy evaluation
#[derive(Debug, Clone)]
pub struct PolicyResult {
    pub policy_id: String,
    pub policy_name: String,
    pub matched: bool,
    pub action: PolicyAction,
    pub severity: u8,
    pub matched_conditions: Vec<String>,
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            policies: Vec::new(),
        }
    }

    pub fn add_policy(&mut self, policy: Policy) {
        self.policies.push(policy);
    }

    /// Evaluate all enabled policies against an event
    pub fn evaluate(&self, event: &Value) -> Vec<PolicyResult> {
        let mut results = Vec::new();

        for policy in &self.policies {
            if !policy.enabled {
                continue;
            }

            let mut matched_conditions = Vec::new();
            let all_match = policy.conditions.iter().all(|condition| {
                let matches = self.evaluate_condition(condition, event);
                if matches {
                    matched_conditions.push(format!(
                        "{} {:?} {}",
                        condition.field, condition.operator, condition.value
                    ));
                }
                matches
            });

            if all_match && !policy.conditions.is_empty() {
                results.push(PolicyResult {
                    policy_id: policy.policy_id.clone(),
                    policy_name: policy.name.clone(),
                    matched: true,
                    action: policy.action.clone(),
                    severity: policy.severity,
                    matched_conditions,
                });
            }
        }

        results
    }

    fn evaluate_condition(&self, condition: &RuleCondition, event: &Value) -> bool {
        let field_value = self.extract_field(event, &condition.field);
        let field_str = match &field_value {
            Some(Value::String(s)) => s.as_str(),
            Some(_) => return false,
            None => return false,
        };

        match condition.operator {
            ConditionOperator::Equals => field_str == condition.value,
            ConditionOperator::Contains => field_str.contains(&condition.value),
            ConditionOperator::StartsWith => field_str.starts_with(&condition.value),
            ConditionOperator::EndsWith => field_str.ends_with(&condition.value),
            ConditionOperator::Regex => {
                // Simplified regex — just substring match for now
                field_str.contains(&condition.value)
            }
        }
    }

    fn extract_field<'a>(&self, event: &'a Value, field_path: &str) -> Option<&'a Value> {
        let parts: Vec<&str> = field_path.split('.').collect();
        let mut current = event;
        for part in parts {
            current = current.get(part)?;
        }
        Some(current)
    }

    pub fn policy_count(&self) -> usize {
        self.policies.len()
    }

    pub fn enabled_policies(&self) -> Vec<&Policy> {
        self.policies.iter().filter(|p| p.enabled).collect()
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_policy_evaluation() {
        let mut engine = PolicyEngine::new();

        engine.add_policy(Policy {
            policy_id: "pol-001".to_string(),
            name: "Block temp execution".to_string(),
            description: "Block processes from /tmp".to_string(),
            policy_type: PolicyType::Process,
            conditions: vec![RuleCondition {
                field: "process.executable".to_string(),
                operator: ConditionOperator::StartsWith,
                value: "/tmp/".to_string(),
            }],
            action: PolicyAction::Block,
            severity: 8,
            enabled: true,
        });

        let event = json!({
            "process": {
                "executable": "/tmp/malware"
            }
        });

        let results = engine.evaluate(&event);
        assert_eq!(results.len(), 1);
        assert!(results[0].matched);
    }
}

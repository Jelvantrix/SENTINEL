use serde::{Deserialize, Serialize};

/// A SENTINEL detection rule (compatible with Sigma import path)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRule {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub status: RuleStatus,
    pub severity: u8,
    pub confidence: ConfidenceLevel,
    pub tactic: Option<String>,
    pub technique: Option<String>,
    pub description: String,
    pub detection: Detection,
    pub explanation_template: Option<String>,
    pub false_positive_estimate: FalsePositiveEstimate,
    pub false_positive_notes: Option<String>,
    pub response_suggestions: Vec<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleStatus {
    Experimental,
    Testing,
    Stable,
    Deprecated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FalsePositiveEstimate {
    None,
    Low,
    Medium,
    High,
}

/// Detection logic for a rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub selection: SelectionCriteria,
    pub condition: String,
}

/// Selection criteria for matching events
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectionCriteria {
    pub event_type: Option<String>,
    pub field_matchers: Vec<FieldMatcher>,
}

/// A single field matcher within a selection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldMatcher {
    pub field: String,
    pub operator: MatchOperator,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOperator {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    GreaterThan,
    LessThan,
}

/// Condition operator for Sigma-imported rules
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOperator {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
}

/// A condition within a converted Sigma rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCondition {
    pub field: String,
    pub operator: ConditionOperator,
    pub value: String,
}

/// A trust/security policy
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub policy_id: String,
    pub name: String,
    pub description: String,
    pub policy_type: PolicyType,
    pub conditions: Vec<RuleCondition>,
    pub action: PolicyAction,
    pub severity: u8,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyType {
    Trust,
    Access,
    Network,
    Process,
    FileIntegrity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Alert,
    Block,
    Log,
    Quarantine,
}

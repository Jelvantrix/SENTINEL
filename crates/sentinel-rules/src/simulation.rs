use crate::types::DetectionRule;
use sentinel_events::NormalizedEvent;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Policy simulation engine — replays events through proposed rules
/// to predict detection outcomes without affecting production.
pub struct SimulationEngine {
    events: Vec<NormalizedEvent>,
}

/// Simulation result for a rule against a set of events
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    pub rule_name: String,
    pub events_tested: usize,
    pub matches: usize,
    pub false_positive_estimate: usize,
    pub matched_event_ids: Vec<Uuid>,
    pub coverage: f64,
}

impl SimulationEngine {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
        }
    }

    /// Load events for simulation
    pub fn load_events(&mut self, events: Vec<NormalizedEvent>) {
        self.events = events;
    }

    /// Add a single event
    pub fn add_event(&mut self, event: NormalizedEvent) {
        self.events.push(event);
    }

    /// Simulate a detection rule against loaded events
    pub fn simulate(&self, rule: &DetectionRule) -> SimulationResult {
        let mut matches = Vec::new();

        for event in &self.events {
            if self.event_matches_rule(event, rule) {
                matches.push(event.event_id);
            }
        }

        let match_count = matches.len();
        let total = self.events.len();

        SimulationResult {
            rule_name: rule.name.clone(),
            events_tested: total,
            matches: match_count,
            false_positive_estimate: 0,
            matched_event_ids: matches,
            coverage: if total > 0 {
                match_count as f64 / total as f64
            } else {
                0.0
            },
        }
    }

    fn event_matches_rule(&self, event: &NormalizedEvent, rule: &DetectionRule) -> bool {
        // Check event type filter
        if let Some(ref event_type_filter) = rule.detection.selection.event_type {
            let event_type_str = format!("{:?}", event.event_type).to_lowercase();
            if !event_type_str.contains(&event_type_filter.to_lowercase()) {
                return false;
            }
        }

        // Check field matchers
        let event_json = serde_json::to_value(event).unwrap_or_default();

        rule.detection.selection.field_matchers.iter().all(|matcher| {
            let field_val = Self::extract_field(&event_json, &matcher.field);
            match field_val {
                Some(serde_json::Value::String(s)) => {
                    matcher.values.iter().any(|v| {
                        match matcher.operator {
                            crate::types::MatchOperator::Equals => *s == *v,
                            crate::types::MatchOperator::Contains => s.contains(v.as_str()),
                            crate::types::MatchOperator::StartsWith => s.starts_with(v.as_str()),
                            crate::types::MatchOperator::EndsWith => s.ends_with(v.as_str()),
                            _ => false,
                        }
                    })
                }
                _ => false,
            }
        })
    }

    fn extract_field<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
        let parts: Vec<&str> = path.split('.').collect();
        let mut current = value;
        for part in parts {
            current = current.get(part)?;
        }
        Some(current)
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }
}

impl Default for SimulationEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;
    use sentinel_events::*;
    use chrono::Utc;

    #[test]
    fn test_simulation() {
        let mut sim = SimulationEngine::new();

        let event = NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            HostInfo {
                hostname: "test-host".to_string(),
                ip: None,
                asset_id: None,
                os: OsType::Linux,
            },
            ActorInfo::default(),
            SourceInfo {
                source_type: SourceType::LinuxAudit,
                name: "test".to_string(),
                raw_event_id: None,
                parser_version: "1.0.0".to_string(),
                collection_host: "test-host".to_string(),
            },
        );

        sim.add_event(event);

        let rule = DetectionRule {
            id: "test-001".to_string(),
            name: "Test Rule".to_string(),
            version: "1.0.0".to_string(),
            author: "test".to_string(),
            status: RuleStatus::Stable,
            severity: 5,
            confidence: ConfidenceLevel::Medium,
            tactic: None,
            technique: None,
            description: "Test rule".to_string(),
            detection: Detection {
                selection: SelectionCriteria {
                    event_type: Some("processstart".to_string()),
                    field_matchers: Vec::new(),
                },
                condition: "selection".to_string(),
            },
            explanation_template: None,
            false_positive_estimate: FalsePositiveEstimate::Low,
            false_positive_notes: None,
            response_suggestions: Vec::new(),
            tags: Vec::new(),
        };

        let result = sim.simulate(&rule);
        assert_eq!(result.events_tested, 1);
        assert_eq!(result.matches, 1);
    }
}

use crate::types::*;
use crate::{Result, RuleError};
use sentinel_events::NormalizedEvent;

/// Rule evaluation engine — matches events against detection rules
pub struct RuleEngine {
    rules: Vec<DetectionRule>,
}

impl RuleEngine {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn add_rule(&mut self, rule: DetectionRule) {
        self.rules.push(rule);
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluate a single event against all loaded rules
    pub fn evaluate(&self, event: &NormalizedEvent) -> Vec<RuleMatch> {
        let mut matches = Vec::new();

        for rule in &self.rules {
            if let Some(rule_match) = self.evaluate_rule(event, rule) {
                matches.push(rule_match);
            }
        }

        matches
    }

    fn evaluate_rule(&self, event: &NormalizedEvent, rule: &DetectionRule) -> Option<RuleMatch> {
        let selection = &rule.detection.selection;

        if let Some(ref expected_type) = selection.event_type {
            let event_type_str = serde_json::to_string(&event.event_type).unwrap_or_default();
            let event_type_str = event_type_str.trim_matches('"');
            if event_type_str != expected_type {
                return None;
            }
        }

        for matcher in &selection.field_matchers {
            if !self.match_field(event, matcher) {
                return None;
            }
        }

        let explanation = rule
            .explanation_template
            .as_ref()
            .map(|tmpl| self.render_explanation(tmpl, event));

        Some(RuleMatch {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            severity: rule.severity,
            confidence: rule.confidence.clone(),
            explanation: explanation.unwrap_or_else(|| format!("Rule {} matched", rule.name)),
            event_id: event.event_id,
        })
    }

    fn match_field(&self, event: &NormalizedEvent, matcher: &FieldMatcher) -> bool {
        let field_value = self.extract_field(event, &matcher.field);

        match &field_value {
            Some(value) => matcher
                .values
                .iter()
                .any(|expected| match &matcher.operator {
                    MatchOperator::Equals => value == expected,
                    MatchOperator::Contains => value.contains(expected.as_str()),
                    MatchOperator::StartsWith => value.starts_with(expected.as_str()),
                    MatchOperator::EndsWith => value.ends_with(expected.as_str()),
                    _ => false,
                }),
            None => false,
        }
    }

    fn extract_field(&self, event: &NormalizedEvent, field: &str) -> Option<String> {
        match field {
            "host.hostname" => Some(event.host.hostname.clone()),
            "actor.user" => event.actor.user.clone(),
            "process.executable" => event.process.as_ref().map(|p| p.executable.clone()),
            "process.command_line" => event.process.as_ref().map(|p| p.command_line.clone()),
            "file.path" => event.file.as_ref().map(|f| f.path.clone()),
            "network.dst_ip" => event.network.as_ref().map(|n| n.dst_ip.clone()),
            "network.dst_port" => event.network.as_ref().map(|n| n.dst_port.to_string()),
            _ => None,
        }
    }

    fn render_explanation(&self, template: &str, event: &NormalizedEvent) -> String {
        let mut result = template.to_string();
        result = result.replace("{host.hostname}", &event.host.hostname);
        result = result.replace("{timestamp}", &event.timestamp.to_rfc3339());
        if let Some(ref user) = event.actor.user {
            result = result.replace("{actor.user}", user);
        }
        if let Some(ref proc) = event.process {
            result = result.replace("{process.executable}", &proc.executable);
            result = result.replace("{process.command_line}", &proc.command_line);
            result = result.replace("{process.pid}", &proc.pid.to_string());
            result = result.replace("{process.ppid}", &proc.ppid.to_string());
        }
        result
    }
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of a rule matching an event
#[derive(Debug, Clone)]
pub struct RuleMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: u8,
    pub confidence: ConfidenceLevel,
    pub explanation: String,
    pub event_id: uuid::Uuid,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinel_events::*;

    fn make_rule() -> DetectionRule {
        DetectionRule {
            id: "test-001".to_string(),
            name: "Suspicious curl execution".to_string(),
            version: "1.0.0".to_string(),
            author: "SENTINEL".to_string(),
            status: RuleStatus::Stable,
            severity: 7,
            confidence: ConfidenceLevel::High,
            tactic: Some("Execution".to_string()),
            technique: Some("T1059".to_string()),
            description: "Detects curl execution".to_string(),
            detection: Detection {
                selection: SelectionCriteria {
                    event_type: Some("process.start".to_string()),
                    field_matchers: vec![FieldMatcher {
                        field: "process.executable".to_string(),
                        operator: MatchOperator::EndsWith,
                        values: vec!["curl".to_string()],
                    }],
                },
                condition: "selection".to_string(),
            },
            explanation_template: Some(
                "{process.executable} executed on {host.hostname}".to_string(),
            ),
            false_positive_estimate: FalsePositiveEstimate::Medium,
            false_positive_notes: None,
            response_suggestions: vec!["Check command line arguments".to_string()],
            tags: vec!["execution".to_string()],
        }
    }

    fn make_event(executable: &str) -> NormalizedEvent {
        NormalizedEvent::new(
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
                collection_host: "test".to_string(),
            },
        )
        .with_process(ProcessInfo {
            pid: 100,
            ppid: 1,
            process_id: uuid::Uuid::new_v4(),
            parent_process_id: None,
            executable: executable.to_string(),
            command_line: format!("{} -s https://example.com", executable),
            working_directory: None,
            start_time: None,
            file_hash_sha256: None,
            is_elevated: false,
            ancestry_depth: 1,
        })
    }

    #[test]
    fn test_rule_match() {
        let mut engine = RuleEngine::new();
        engine.add_rule(make_rule());

        let event = make_event("/usr/bin/curl");
        let matches = engine.evaluate(&event);

        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_name, "Suspicious curl execution");
        assert_eq!(matches[0].severity, 7);
    }

    #[test]
    fn test_rule_no_match() {
        let mut engine = RuleEngine::new();
        engine.add_rule(make_rule());

        let event = make_event("/usr/bin/ls");
        let matches = engine.evaluate(&event);

        assert!(matches.is_empty());
    }
}

use chrono::{DateTime, Utc};
use sentinel_events::NormalizedEvent;
use sentinel_rules::detection::{RuleEngine, RuleMatch};
use uuid::Uuid;

/// The correlation engine — connects related events across domains,
/// applies detection rules, and identifies multi-step attack patterns.
pub struct Correlator {
    rule_engine: RuleEngine,
    correlation_window: std::time::Duration,
    event_buffer: Vec<BufferedEvent>,
}

#[derive(Debug, Clone)]
struct BufferedEvent {
    event: NormalizedEvent,
    _matches: Vec<RuleMatch>,
    ingested_at: DateTime<Utc>,
}

/// A correlation result linking multiple events
#[derive(Debug, Clone)]
pub struct CorrelationResult {
    pub correlation_id: Uuid,
    pub related_events: Vec<Uuid>,
    pub rule_matches: Vec<RuleMatch>,
    pub max_severity: u8,
    pub description: String,
    pub created_at: DateTime<Utc>,
}

impl Correlator {
    pub fn new(rule_engine: RuleEngine, window_seconds: u64) -> Self {
        Self {
            rule_engine,
            correlation_window: std::time::Duration::from_secs(window_seconds),
            event_buffer: Vec::new(),
        }
    }

    /// Process a single event through rule evaluation and correlation
    pub fn process(&mut self, event: &NormalizedEvent) -> Vec<CorrelationResult> {
        let matches = self.rule_engine.evaluate(event);
        let mut results = Vec::new();

        if !matches.is_empty() {
            let max_severity = matches.iter().map(|m| m.severity).max().unwrap_or(0);

            let related = self.find_related_events(event);

            let mut related_ids: Vec<Uuid> = related.iter().map(|e| e.event.event_id).collect();
            related_ids.push(event.event_id);

            let description = format!(
                "{} rule(s) matched on host {} — {}",
                matches.len(),
                event.host.hostname,
                matches
                    .iter()
                    .map(|m| m.rule_name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );

            results.push(CorrelationResult {
                correlation_id: Uuid::new_v4(),
                related_events: related_ids,
                rule_matches: matches.clone(),
                max_severity,
                description,
                created_at: Utc::now(),
            });
        }

        self.event_buffer.push(BufferedEvent {
            event: event.clone(),
            _matches: matches,
            ingested_at: Utc::now(),
        });

        self.prune_buffer();

        results
    }

    fn find_related_events(&self, event: &NormalizedEvent) -> Vec<&BufferedEvent> {
        self.event_buffer
            .iter()
            .filter(|buffered| {
                buffered.event.host.hostname == event.host.hostname
                    || buffered.event.actor.user == event.actor.user
            })
            .collect()
    }

    fn prune_buffer(&mut self) {
        let cutoff =
            Utc::now() - chrono::Duration::from_std(self.correlation_window).unwrap_or_default();
        self.event_buffer.retain(|e| e.ingested_at > cutoff);
    }

    pub fn buffered_event_count(&self) -> usize {
        self.event_buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_events::*;
    use sentinel_rules::types::*;

    #[test]
    fn test_correlator_basic() {
        let rule_engine = RuleEngine::new();
        let mut correlator = Correlator::new(rule_engine, 300);

        let event = NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            HostInfo {
                hostname: "test".to_string(),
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
        );

        let results = correlator.process(&event);
        assert!(results.is_empty()); // No rules loaded
        assert_eq!(correlator.buffered_event_count(), 1);
    }
}

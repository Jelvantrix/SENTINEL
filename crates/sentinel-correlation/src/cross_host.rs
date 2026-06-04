use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// Cross-host correlator — detects coordinated activity across
/// multiple hosts within a time window (lateral movement detection).
pub struct CrossHostCorrelator {
    max_time_window: Duration,
    min_hosts_for_campaign: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossHostEvent {
    pub event_id: Uuid,
    pub hostname: String,
    pub timestamp: DateTime<Utc>,
    pub event_type: String,
    pub actor: Option<String>,
    pub destination: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossHostCorrelation {
    pub correlation_id: Uuid,
    pub hosts_involved: Vec<String>,
    pub events: Vec<CrossHostEvent>,
    pub time_span: Duration,
    pub correlation_type: CrossHostCorrelationType,
    pub confidence: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CrossHostCorrelationType {
    LateralMovement,
    CoordinatedLogin,
    SharedIndicator,
    CampaignActivity,
}

impl CrossHostCorrelator {
    pub fn new() -> Self {
        Self {
            max_time_window: Duration::minutes(30),
            min_hosts_for_campaign: 3,
        }
    }

    pub fn with_window(mut self, minutes: i64) -> Self {
        self.max_time_window = Duration::minutes(minutes);
        self
    }

    /// Detect lateral movement patterns across hosts
    pub fn detect_lateral_movement(
        &self,
        events: &[CrossHostEvent],
    ) -> Vec<CrossHostCorrelation> {
        let mut correlations = Vec::new();

        // Group events by actor
        let mut by_actor: HashMap<&str, Vec<&CrossHostEvent>> = HashMap::new();
        for event in events {
            if let Some(ref actor) = event.actor {
                by_actor.entry(actor.as_str()).or_default().push(event);
            }
        }

        // For each actor, find activity spanning multiple hosts
        for (actor, actor_events) in &by_actor {
            let hosts: std::collections::HashSet<_> = actor_events.iter().map(|e| e.hostname.as_str()).collect();

            if hosts.len() < 2 {
                continue;
            }

            // Check if events are within the time window
            let timestamps: Vec<_> = actor_events.iter().map(|e| e.timestamp).collect();
            let min_time = timestamps.iter().min().unwrap();
            let max_time = timestamps.iter().max().unwrap();
            let span = *max_time - *min_time;

            if span <= self.max_time_window {
                let confidence = (hosts.len() as f64 / 5.0).min(1.0);

                correlations.push(CrossHostCorrelation {
                    correlation_id: Uuid::new_v4(),
                    hosts_involved: hosts.into_iter().map(|s| s.to_string()).collect(),
                    events: actor_events.iter().map(|e| (*e).clone()).collect(),
                    time_span: span,
                    correlation_type: CrossHostCorrelationType::LateralMovement,
                    confidence,
                    description: format!(
                        "Actor '{}' active on {} hosts within {} minutes",
                        actor,
                        actor_events.len(),
                        span.num_minutes()
                    ),
                });
            }
        }

        correlations
    }

    /// Detect coordinated login patterns
    pub fn detect_coordinated_logins(
        &self,
        events: &[CrossHostEvent],
    ) -> Vec<CrossHostCorrelation> {
        let login_events: Vec<_> = events
            .iter()
            .filter(|e| e.event_type.contains("login") || e.event_type.contains("auth"))
            .collect();

        let mut by_source: HashMap<&str, Vec<&CrossHostEvent>> = HashMap::new();
        for event in &login_events {
            if let Some(ref src) = event.destination {
                by_source.entry(src.as_str()).or_default().push(event);
            }
        }

        let mut correlations = Vec::new();

        for (source, source_events) in &by_source {
            let target_hosts: std::collections::HashSet<_> = source_events.iter().map(|e| e.hostname.as_str()).collect();

            if target_hosts.len() >= self.min_hosts_for_campaign {
                correlations.push(CrossHostCorrelation {
                    correlation_id: Uuid::new_v4(),
                    hosts_involved: target_hosts.into_iter().map(|s| s.to_string()).collect(),
                    events: source_events.iter().map(|e| (*e).clone()).collect(),
                    time_span: Duration::zero(),
                    correlation_type: CrossHostCorrelationType::CoordinatedLogin,
                    confidence: 0.8,
                    description: format!(
                        "Source '{}' logged into {} hosts",
                        source,
                        source_events.len()
                    ),
                });
            }
        }

        correlations
    }
}

impl Default for CrossHostCorrelator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lateral_movement_detection() {
        let correlator = CrossHostCorrelator::new();

        let now = Utc::now();
        let events = vec![
            CrossHostEvent {
                event_id: Uuid::new_v4(),
                hostname: "host1".to_string(),
                timestamp: now,
                event_type: "login".to_string(),
                actor: Some("admin".to_string()),
                destination: None,
                port: None,
            },
            CrossHostEvent {
                event_id: Uuid::new_v4(),
                hostname: "host2".to_string(),
                timestamp: now + Duration::minutes(5),
                event_type: "login".to_string(),
                actor: Some("admin".to_string()),
                destination: None,
                port: None,
            },
        ];

        let results = correlator.detect_lateral_movement(&events);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].hosts_involved.len(), 2);
    }
}

use crate::model::*;
use crate::{Result, TimelineError};
use chrono::{DateTime, Utc, Duration};
use sentinel_events::NormalizedEvent;
use std::collections::HashMap;
use uuid::Uuid;

/// Builds timelines from normalized events — handles multi-domain merging,
/// time windowing, and ordering.
pub struct TimelineBuilder {
    entries: Vec<TimelineEntry>,
    entries_by_host: HashMap<String, Vec<usize>>,
    entries_by_domain: HashMap<EventDomain, Vec<usize>>,
}

impl TimelineBuilder {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            entries_by_host: HashMap::new(),
            entries_by_domain: HashMap::new(),
        }
    }

    /// Add a normalized event to the timeline
    pub fn add_event(&mut self, event: &NormalizedEvent) -> TimelineEntry {
        let domain = EventDomain::from(&event.event_class);
        let summary = Self::build_summary(event);

        let entry = TimelineEntry {
            event_id: event.event_id,
            timestamp: event.timestamp,
            event_class: event.event_class.clone(),
            event_type: event.event_type.clone(),
            hostname: event.host.hostname.clone(),
            actor: event.actor.user.clone(),
            summary,
            severity: event.scoring.severity,
            causal_parent: None,
            causal_children: Vec::new(),
            phase: None,
            is_baseline_deviation: false,
            domain,
        };

        let idx = self.entries.len();
        self.entries_by_host
            .entry(event.host.hostname.clone())
            .or_default()
            .push(idx);
        self.entries_by_domain
            .entry(domain)
            .or_default()
            .push(idx);

        self.entries.push(entry.clone());
        entry
    }

    /// Get all entries sorted by timestamp
    pub fn sorted_entries(&self) -> Vec<&TimelineEntry> {
        let mut entries: Vec<&TimelineEntry> = self.entries.iter().collect();
        entries.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        entries
    }

    /// Get entries for a specific host
    pub fn entries_for_host(&self, hostname: &str) -> Vec<&TimelineEntry> {
        match self.entries_by_host.get(hostname) {
            Some(indices) => {
                let mut entries: Vec<&TimelineEntry> =
                    indices.iter().filter_map(|i| self.entries.get(*i)).collect();
                entries.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
                entries
            }
            None => Vec::new(),
        }
    }

    /// Get entries for a specific domain
    pub fn entries_for_domain(&self, domain: &EventDomain) -> Vec<&TimelineEntry> {
        match self.entries_by_domain.get(domain) {
            Some(indices) => {
                let mut entries: Vec<&TimelineEntry> =
                    indices.iter().filter_map(|i| self.entries.get(*i)).collect();
                entries.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
                entries
            }
            None => Vec::new(),
        }
    }

    /// Get a time window of entries
    pub fn window(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<TimelineWindow> {
        if start >= end {
            return Err(TimelineError::InvalidTimeRange(
                format!("start ({}) must be before end ({})", start, end),
            ));
        }

        let entries: Vec<TimelineEntry> = self
            .entries
            .iter()
            .filter(|e| e.timestamp >= start && e.timestamp <= end)
            .cloned()
            .collect();

        let domains_present: Vec<EventDomain> = entries
            .iter()
            .map(|e| e.domain)
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        let count = entries.len();
        Ok(TimelineWindow {
            start,
            end,
            entries,
            entry_count: count,
            domains_present,
        })
    }

    /// Get entries within N seconds of a reference event
    pub fn context_window(
        &self,
        event_id: &Uuid,
        seconds_before: i64,
        seconds_after: i64,
    ) -> Result<Vec<&TimelineEntry>> {
        let reference = self
            .entries
            .iter()
            .find(|e| e.event_id == *event_id)
            .ok_or_else(|| TimelineError::EventNotFound(event_id.to_string()))?;

        let start = reference.timestamp - Duration::seconds(seconds_before);
        let end = reference.timestamp + Duration::seconds(seconds_after);

        let mut context: Vec<&TimelineEntry> = self
            .entries
            .iter()
            .filter(|e| e.timestamp >= start && e.timestamp <= end)
            .collect();
        context.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        Ok(context)
    }

    /// Total number of entries
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Unique hosts in the timeline
    pub fn hosts(&self) -> Vec<&str> {
        self.entries_by_host.keys().map(|k| k.as_str()).collect()
    }

    fn build_summary(event: &NormalizedEvent) -> String {
        match &event.event_type {
            sentinel_events::EventType::ProcessStart => {
                if let Some(ref proc) = event.process {
                    format!("Process started: {} (PID {})", proc.executable, proc.pid)
                } else {
                    "Process started".to_string()
                }
            }
            sentinel_events::EventType::ProcessStop => {
                if let Some(ref proc) = event.process {
                    format!("Process stopped: {} (PID {})", proc.executable, proc.pid)
                } else {
                    "Process stopped".to_string()
                }
            }
            sentinel_events::EventType::FileCreate
            | sentinel_events::EventType::FileWrite
            | sentinel_events::EventType::FileDelete => {
                if let Some(ref file) = event.file {
                    format!("File {:?}: {}", file.operation, file.path)
                } else {
                    format!("File event: {:?}", event.event_type)
                }
            }
            sentinel_events::EventType::NetworkConnect => {
                if let Some(ref net) = event.network {
                    format!(
                        "Connection: {}:{} → {}:{}",
                        net.src_ip, net.src_port, net.dst_ip, net.dst_port
                    )
                } else {
                    "Network connection".to_string()
                }
            }
            sentinel_events::EventType::IdentityLogin => {
                format!(
                    "Login: {} on {}",
                    event.actor.user.as_deref().unwrap_or("unknown"),
                    event.host.hostname
                )
            }
            sentinel_events::EventType::IdentityPrivilegeChange => {
                format!(
                    "Privilege change: {} on {}",
                    event.actor.user.as_deref().unwrap_or("unknown"),
                    event.host.hostname
                )
            }
            _ => format!("{:?}", event.event_type),
        }
    }
}

impl Default for TimelineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_events::*;
    use chrono::Utc;

    fn make_event(event_type: EventType, hostname: &str) -> NormalizedEvent {
        NormalizedEvent::new(
            EventClass::Process,
            event_type,
            Utc::now(),
            HostInfo {
                hostname: hostname.to_string(),
                ip: None,
                asset_id: None,
                os: OsType::Linux,
            },
            ActorInfo {
                user: Some("root".to_string()),
                ..Default::default()
            },
            SourceInfo {
                source_type: SourceType::LinuxAudit,
                name: "test".to_string(),
                raw_event_id: None,
                parser_version: "1.0.0".to_string(),
                collection_host: hostname.to_string(),
            },
        )
    }

    #[test]
    fn test_timeline_builder() {
        let mut builder = TimelineBuilder::new();
        let e1 = make_event(EventType::ProcessStart, "host1");
        let e2 = make_event(EventType::ProcessStop, "host1");
        let e3 = make_event(EventType::ProcessStart, "host2");

        builder.add_event(&e1);
        builder.add_event(&e2);
        builder.add_event(&e3);

        assert_eq!(builder.len(), 3);
        assert_eq!(builder.entries_for_host("host1").len(), 2);
        assert_eq!(builder.entries_for_host("host2").len(), 1);
    }

    #[test]
    fn test_context_window() {
        let mut builder = TimelineBuilder::new();
        let e1 = make_event(EventType::ProcessStart, "host1");
        let entry = builder.add_event(&e1);

        let context = builder.context_window(&entry.event_id, 60, 60).unwrap();
        assert!(!context.is_empty());
    }
}

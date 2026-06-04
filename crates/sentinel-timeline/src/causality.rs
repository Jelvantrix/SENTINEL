use crate::model::*;

use chrono::Duration;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Causal edge inference engine — determines which events likely caused
/// which other events based on temporal proximity, entity relationships,
/// and domain-specific heuristics.
pub struct CausalityEngine {
    max_causal_gap_seconds: i64,
}

impl CausalityEngine {
    pub fn new() -> Self {
        Self {
            max_causal_gap_seconds: 5,
        }
    }

    pub fn with_max_gap(mut self, seconds: i64) -> Self {
        self.max_causal_gap_seconds = seconds;
        self
    }

    /// Infer causal edges between timeline entries.
    /// Returns a map of event_id -> parent_event_id.
    pub fn infer_causality(&self, entries: &[TimelineEntry]) -> HashMap<Uuid, Uuid> {
        let mut causal_map = HashMap::new();

        let mut sorted: Vec<&TimelineEntry> = entries.iter().collect();
        sorted.sort_by_key(|e| e.timestamp);

        let by_host: HashMap<&str, Vec<&TimelineEntry>> = {
            let mut map: HashMap<&str, Vec<&TimelineEntry>> = HashMap::new();
            for entry in &sorted {
                map.entry(entry.hostname.as_str())
                    .or_default()
                    .push(entry);
            }
            map
        };

        for (_host, host_entries) in &by_host {
            for i in 0..host_entries.len() {
                for j in (0..i).rev() {
                    let candidate_parent = host_entries[j];
                    let candidate_child = host_entries[i];

                    let gap = candidate_child
                        .timestamp
                        .signed_duration_since(candidate_parent.timestamp);

                    if gap > Duration::seconds(self.max_causal_gap_seconds) {
                        break;
                    }

                    if self.is_causal_relationship(candidate_parent, candidate_child) {
                        causal_map.insert(candidate_child.event_id, candidate_parent.event_id);
                        break;
                    }
                }
            }
        }

        causal_map
    }

    /// Build causal chains from the inferred map
    pub fn build_chains(
        &self,
        entries: &[TimelineEntry],
        causal_map: &HashMap<Uuid, Uuid>,
    ) -> Vec<CausalChain> {
        let children: HashMap<Uuid, Vec<Uuid>> = {
            let mut map: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
            for (child, parent) in causal_map {
                map.entry(*parent).or_default().push(*child);
            }
            map
        };

        let roots: Vec<Uuid> = entries
            .iter()
            .filter(|e| !causal_map.contains_key(&e.event_id))
            .filter(|e| children.contains_key(&e.event_id))
            .map(|e| e.event_id)
            .collect();

        let entry_map: HashMap<Uuid, &TimelineEntry> =
            entries.iter().map(|e| (e.event_id, e)).collect();

        let mut chains = Vec::new();
        for root in roots {
            let mut chain = Vec::new();
            let mut domains = HashSet::new();
            let mut stack = vec![root];

            while let Some(current) = stack.pop() {
                chain.push(current);
                if let Some(entry) = entry_map.get(&current) {
                    domains.insert(entry.domain);
                }
                if let Some(children_list) = children.get(&current) {
                    for child in children_list {
                        stack.push(*child);
                    }
                }
            }

            let depth = chain.len();
            chains.push(CausalChain {
                root_event: root,
                chain,
                depth,
                involves_domains: domains.into_iter().collect(),
            });
        }

        chains
    }

    fn is_causal_relationship(&self, parent: &TimelineEntry, child: &TimelineEntry) -> bool {
        use sentinel_events::EventClass;
        match (&parent.event_class, &child.event_class) {
            // Process spawns another process
            (EventClass::Process, EventClass::Process) => true,
            // Process creates a file
            (EventClass::Process, EventClass::File) => true,
            // Process initiates a network connection
            (EventClass::Process, EventClass::Network) => true,
            // Login leads to process execution
            (EventClass::Identity, EventClass::Process) => true,
            // Config change triggers system event
            (EventClass::Config, EventClass::System) => true,
            // File write triggers process start (possible persistence)
            (EventClass::File, EventClass::Process) => true,
            _ => false,
        }
    }
}

impl Default for CausalityEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinel_events::{EventClass, EventType};

    fn make_entry(
        class: EventClass,
        event_type: EventType,
        host: &str,
        secs_offset: i64,
    ) -> TimelineEntry {
        TimelineEntry {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now() + Duration::seconds(secs_offset),
            event_class: class.clone(),
            event_type,
            hostname: host.to_string(),
            actor: Some("root".to_string()),
            summary: "test".to_string(),
            severity: None,
            causal_parent: None,
            causal_children: Vec::new(),
            phase: None,
            is_baseline_deviation: false,
            domain: EventDomain::from(&class),
        }
    }

    #[test]
    fn test_causality_inference() {
        let entries = vec![
            make_entry(EventClass::Process, EventType::ProcessStart, "host1", 0),
            make_entry(EventClass::Network, EventType::NetworkConnect, "host1", 2),
            make_entry(EventClass::File, EventType::FileWrite, "host1", 3),
        ];

        let engine = CausalityEngine::new().with_max_gap(10);
        let causal_map = engine.infer_causality(&entries);

        // Network connect should be caused by process start
        assert!(causal_map.contains_key(&entries[1].event_id));
        // File write should be caused by network connect or process start
        assert!(causal_map.contains_key(&entries[2].event_id));
    }

    #[test]
    fn test_causal_chains() {
        let entries = vec![
            make_entry(EventClass::Process, EventType::ProcessStart, "host1", 0),
            make_entry(EventClass::Network, EventType::NetworkConnect, "host1", 1),
        ];

        let engine = CausalityEngine::new().with_max_gap(10);
        let causal_map = engine.infer_causality(&entries);
        let chains = engine.build_chains(&entries, &causal_map);

        assert!(!chains.is_empty());
        assert!(chains[0].depth >= 2);
    }
}

use crate::model::*;
use crate::{Result, TimelineError};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use uuid::Uuid;

/// Temporal Replay Engine — reconstructs system state at any point in time
/// by replaying events forward from the last known snapshot.
pub struct TemporalReplayEngine {
    events: Vec<ReplayEvent>,
    snapshots: Vec<StateSnapshot>,
}

#[derive(Debug, Clone)]
pub struct ReplayEvent {
    pub event_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub hostname: String,
    pub action: ReplayAction,
}

#[derive(Debug, Clone)]
pub enum ReplayAction {
    ProcessStart {
        pid: u32,
        ppid: u32,
        executable: String,
        user: String,
        is_elevated: bool,
    },
    ProcessStop {
        pid: u32,
    },
    ConnectionOpen {
        src_ip: String,
        src_port: u16,
        dst_ip: String,
        dst_port: u16,
        protocol: String,
    },
    ConnectionClose {
        src_ip: String,
        src_port: u16,
        dst_ip: String,
        dst_port: u16,
    },
    FileChange {
        path: String,
        operation: String,
        actor: Option<String>,
    },
}

impl TemporalReplayEngine {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            snapshots: Vec::new(),
        }
    }

    /// Add a replay event
    pub fn add_event(&mut self, event: ReplayEvent) {
        self.events.push(event);
    }

    /// Add a state snapshot (baseline or checkpoint)
    pub fn add_snapshot(&mut self, snapshot: StateSnapshot) {
        self.snapshots.push(snapshot);
    }

    /// Reconstruct system state at a specific point in time for a host.
    /// Finds the nearest snapshot before the target time, then replays
    /// events forward to reconstruct state.
    pub fn state_at(
        &self,
        hostname: &str,
        target_time: DateTime<Utc>,
    ) -> Result<StateSnapshot> {
        let base_snapshot = self
            .snapshots
            .iter()
            .filter(|s| s.hostname == hostname && s.timestamp <= target_time)
            .max_by_key(|s| s.timestamp);

        let (mut processes, mut connections, mut file_changes, start_time) =
            match base_snapshot {
                Some(snap) => (
                    snap.active_processes.clone(),
                    snap.open_connections.clone(),
                    snap.recent_file_changes.clone(),
                    snap.timestamp,
                ),
                None => (Vec::new(), Vec::new(), Vec::new(), DateTime::<Utc>::MIN_UTC),
            };

        let mut relevant_events: Vec<&ReplayEvent> = self
            .events
            .iter()
            .filter(|e| {
                e.hostname == hostname
                    && e.timestamp > start_time
                    && e.timestamp <= target_time
            })
            .collect();
        relevant_events.sort_by_key(|e| e.timestamp);

        for event in relevant_events {
            match &event.action {
                ReplayAction::ProcessStart {
                    pid,
                    ppid,
                    executable,
                    user,
                    is_elevated,
                } => {
                    processes.push(ProcessSnapshot {
                        pid: *pid,
                        ppid: *ppid,
                        executable: executable.clone(),
                        user: user.clone(),
                        start_time: Some(event.timestamp),
                        is_elevated: *is_elevated,
                    });
                }
                ReplayAction::ProcessStop { pid } => {
                    processes.retain(|p| p.pid != *pid);
                }
                ReplayAction::ConnectionOpen {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    protocol,
                } => {
                    connections.push(ConnectionSnapshot {
                        src_ip: src_ip.clone(),
                        src_port: *src_port,
                        dst_ip: dst_ip.clone(),
                        dst_port: *dst_port,
                        protocol: protocol.clone(),
                        state: "established".to_string(),
                    });
                }
                ReplayAction::ConnectionClose {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                } => {
                    connections.retain(|c| {
                        !(c.src_ip == *src_ip
                            && c.src_port == *src_port
                            && c.dst_ip == *dst_ip
                            && c.dst_port == *dst_port)
                    });
                }
                ReplayAction::FileChange {
                    path,
                    operation,
                    actor,
                } => {
                    file_changes.push(FileChangeSnapshot {
                        path: path.clone(),
                        operation: operation.clone(),
                        timestamp: event.timestamp,
                        actor: actor.clone(),
                    });
                }
            }
        }

        Ok(StateSnapshot {
            timestamp: target_time,
            hostname: hostname.to_string(),
            active_processes: processes,
            open_connections: connections,
            recent_file_changes: file_changes,
        })
    }

    /// Compute diff between two points in time for a host
    pub fn diff(
        &self,
        hostname: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<StateDiff> {
        if from >= to {
            return Err(TimelineError::InvalidTimeRange(
                format!("from ({}) must be before to ({})", from, to),
            ));
        }

        let state_from = self.state_at(hostname, from)?;
        let state_to = self.state_at(hostname, to)?;

        let from_pids: HashMap<u32, &ProcessSnapshot> =
            state_from.active_processes.iter().map(|p| (p.pid, p)).collect();
        let to_pids: HashMap<u32, &ProcessSnapshot> =
            state_to.active_processes.iter().map(|p| (p.pid, p)).collect();

        let new_processes: Vec<ProcessSnapshot> = state_to
            .active_processes
            .iter()
            .filter(|p| !from_pids.contains_key(&p.pid))
            .cloned()
            .collect();

        let stopped_processes: Vec<ProcessSnapshot> = state_from
            .active_processes
            .iter()
            .filter(|p| !to_pids.contains_key(&p.pid))
            .cloned()
            .collect();

        let from_conns: Vec<String> = state_from
            .open_connections
            .iter()
            .map(|c| format!("{}:{}->{}:{}", c.src_ip, c.src_port, c.dst_ip, c.dst_port))
            .collect();
        let to_conns: Vec<String> = state_to
            .open_connections
            .iter()
            .map(|c| format!("{}:{}->{}:{}", c.src_ip, c.src_port, c.dst_ip, c.dst_port))
            .collect();

        let new_connections: Vec<ConnectionSnapshot> = state_to
            .open_connections
            .iter()
            .filter(|c| {
                let key = format!("{}:{}->{}:{}", c.src_ip, c.src_port, c.dst_ip, c.dst_port);
                !from_conns.contains(&key)
            })
            .cloned()
            .collect();

        let closed_connections: Vec<ConnectionSnapshot> = state_from
            .open_connections
            .iter()
            .filter(|c| {
                let key = format!("{}:{}->{}:{}", c.src_ip, c.src_port, c.dst_ip, c.dst_port);
                !to_conns.contains(&key)
            })
            .cloned()
            .collect();

        let file_changes: Vec<FileChangeSnapshot> = state_to
            .recent_file_changes
            .iter()
            .filter(|f| f.timestamp > from && f.timestamp <= to)
            .cloned()
            .collect();

        Ok(StateDiff {
            from_time: from,
            to_time: to,
            hostname: hostname.to_string(),
            new_processes,
            stopped_processes,
            new_connections,
            closed_connections,
            file_changes,
        })
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }
}

impl Default for TemporalReplayEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn test_replay_state_at() {
        let mut engine = TemporalReplayEngine::new();
        let base = Utc::now();

        engine.add_event(ReplayEvent {
            event_id: Uuid::new_v4(),
            timestamp: base,
            hostname: "host1".to_string(),
            action: ReplayAction::ProcessStart {
                pid: 1000,
                ppid: 1,
                executable: "/usr/bin/bash".to_string(),
                user: "root".to_string(),
                is_elevated: true,
            },
        });

        engine.add_event(ReplayEvent {
            event_id: Uuid::new_v4(),
            timestamp: base + Duration::seconds(5),
            hostname: "host1".to_string(),
            action: ReplayAction::ProcessStart {
                pid: 1001,
                ppid: 1000,
                executable: "/usr/bin/curl".to_string(),
                user: "root".to_string(),
                is_elevated: false,
            },
        });

        engine.add_event(ReplayEvent {
            event_id: Uuid::new_v4(),
            timestamp: base + Duration::seconds(10),
            hostname: "host1".to_string(),
            action: ReplayAction::ProcessStop { pid: 1001 },
        });

        let state_at_7s = engine
            .state_at("host1", base + Duration::seconds(7))
            .unwrap();
        assert_eq!(state_at_7s.active_processes.len(), 2);

        let state_at_12s = engine
            .state_at("host1", base + Duration::seconds(12))
            .unwrap();
        assert_eq!(state_at_12s.active_processes.len(), 1);
        assert_eq!(state_at_12s.active_processes[0].pid, 1000);
    }

    #[test]
    fn test_replay_diff() {
        let mut engine = TemporalReplayEngine::new();
        let base = Utc::now();

        engine.add_event(ReplayEvent {
            event_id: Uuid::new_v4(),
            timestamp: base + Duration::seconds(1),
            hostname: "host1".to_string(),
            action: ReplayAction::ProcessStart {
                pid: 2000,
                ppid: 1,
                executable: "/tmp/malware".to_string(),
                user: "nobody".to_string(),
                is_elevated: false,
            },
        });

        let diff = engine
            .diff("host1", base, base + Duration::seconds(5))
            .unwrap();
        assert_eq!(diff.new_processes.len(), 1);
        assert_eq!(diff.new_processes[0].executable, "/tmp/malware");
    }
}

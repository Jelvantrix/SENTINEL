use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use sentinel_events::{EventClass, EventType};

/// A timeline entry — an event with temporal context and causal metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub event_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub event_class: EventClass,
    pub event_type: EventType,
    pub hostname: String,
    pub actor: Option<String>,
    pub summary: String,
    pub severity: Option<u8>,
    pub causal_parent: Option<Uuid>,
    pub causal_children: Vec<Uuid>,
    pub phase: Option<IncidentPhase>,
    pub is_baseline_deviation: bool,
    pub domain: EventDomain,
}

/// Which incident phase this event belongs to (if part of a detected chain)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IncidentPhase {
    InitialAccess,
    Execution,
    Persistence,
    PrivilegeEscalation,
    DefenseEvasion,
    CredentialAccess,
    Discovery,
    LateralMovement,
    Collection,
    Exfiltration,
    Impact,
}

/// Domain classification for multi-domain timeline merging
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum EventDomain {
    Process,
    File,
    Network,
    Identity,
    Config,
    System,
}

impl From<&EventClass> for EventDomain {
    fn from(class: &EventClass) -> Self {
        match class {
            EventClass::Process => EventDomain::Process,
            EventClass::File => EventDomain::File,
            EventClass::Network => EventDomain::Network,
            EventClass::Identity => EventDomain::Identity,
            EventClass::Config => EventDomain::Config,
            EventClass::System | EventClass::Alert => EventDomain::System,
        }
    }
}

/// A timeline window — a time range with its events
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub entries: Vec<TimelineEntry>,
    pub entry_count: usize,
    pub domains_present: Vec<EventDomain>,
}

/// Result of a causal chain analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CausalChain {
    pub root_event: Uuid,
    pub chain: Vec<Uuid>,
    pub depth: usize,
    pub involves_domains: Vec<EventDomain>,
}

/// Snapshot of system state at a point in time
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub timestamp: DateTime<Utc>,
    pub hostname: String,
    pub active_processes: Vec<ProcessSnapshot>,
    pub open_connections: Vec<ConnectionSnapshot>,
    pub recent_file_changes: Vec<FileChangeSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub executable: String,
    pub user: String,
    pub start_time: Option<DateTime<Utc>>,
    pub is_elevated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChangeSnapshot {
    pub path: String,
    pub operation: String,
    pub timestamp: DateTime<Utc>,
    pub actor: Option<String>,
}

/// Diff between two state snapshots
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateDiff {
    pub from_time: DateTime<Utc>,
    pub to_time: DateTime<Utc>,
    pub hostname: String,
    pub new_processes: Vec<ProcessSnapshot>,
    pub stopped_processes: Vec<ProcessSnapshot>,
    pub new_connections: Vec<ConnectionSnapshot>,
    pub closed_connections: Vec<ConnectionSnapshot>,
    pub file_changes: Vec<FileChangeSnapshot>,
}

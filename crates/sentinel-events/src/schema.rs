use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::types::*;

/// Canonical normalized event — the universal data unit flowing through SENTINEL.
/// Conforms to the sentinel/event/v1 schema specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedEvent {
    pub event_id: Uuid,
    pub schema_version: String,
    pub event_class: EventClass,
    pub event_type: EventType,
    pub timestamp: DateTime<Utc>,
    pub ingestion_timestamp: DateTime<Utc>,
    pub host: HostInfo,
    pub actor: ActorInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<FileInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryInfo>,
    pub source: SourceInfo,
    pub scoring: ScoringInfo,
    pub provenance: ProvenanceInfo,
}

impl NormalizedEvent {
    pub fn new(
        event_class: EventClass,
        event_type: EventType,
        timestamp: DateTime<Utc>,
        host: HostInfo,
        actor: ActorInfo,
        source: SourceInfo,
    ) -> Self {
        Self {
            event_id: Uuid::now_v7(),
            schema_version: "1.0.0".to_string(),
            event_class,
            event_type,
            timestamp,
            ingestion_timestamp: Utc::now(),
            host,
            actor,
            process: None,
            file: None,
            network: None,
            registry: None,
            source,
            scoring: ScoringInfo::default(),
            provenance: ProvenanceInfo::default(),
        }
    }

    pub fn with_process(mut self, process: ProcessInfo) -> Self {
        self.process = Some(process);
        self
    }

    pub fn with_file(mut self, file: FileInfo) -> Self {
        self.file = Some(file);
        self
    }

    pub fn with_network(mut self, network: NetworkInfo) -> Self {
        self.network = Some(network);
        self
    }

    pub fn with_registry(mut self, registry: RegistryInfo) -> Self {
        self.registry = Some(registry);
        self
    }
}

/// Host information — the computing endpoint where the event occurred
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub ip: Option<String>,
    pub asset_id: Option<Uuid>,
    pub os: OsType,
}

/// Actor information — the principal that caused the event
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ActorInfo {
    pub user: Option<String>,
    pub uid: Option<u32>,
    pub identity_id: Option<Uuid>,
    pub is_elevated: bool,
    pub session_id: Option<String>,
}

/// Process information attached to process-class events
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub process_id: Uuid,
    pub parent_process_id: Option<Uuid>,
    pub executable: String,
    pub command_line: String,
    pub working_directory: Option<String>,
    pub start_time: Option<DateTime<Utc>>,
    pub file_hash_sha256: Option<String>,
    pub is_elevated: bool,
    pub ancestry_depth: u32,
}

/// File information attached to file-class events
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    pub operation: FileOperation,
    pub hash_sha256: Option<String>,
    pub size_bytes: Option<u64>,
    pub is_executable: bool,
}

/// Network flow information attached to network-class events
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub direction: FlowDirection,
    pub bytes_sent: Option<u64>,
    pub bytes_recv: Option<u64>,
    pub dns_hostname: Option<String>,
    pub flow_state: FlowState,
}

/// Registry information (Windows-specific)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryInfo {
    pub key_path: String,
    pub value_name: Option<String>,
    pub operation: RegistryOperation,
    pub data_type: Option<String>,
    pub data_preview: Option<String>,
}

/// Source metadata — where the raw event came from
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceInfo {
    pub source_type: SourceType,
    pub name: String,
    pub raw_event_id: Option<String>,
    pub parser_version: String,
    pub collection_host: String,
}

/// Scoring metadata attached during correlation and analysis
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScoringInfo {
    pub severity: Option<u8>,
    pub confidence: Option<f32>,
    pub rule_matches: Vec<String>,
    pub explanation: Option<String>,
}

/// Provenance tracking for data lineage
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvenanceInfo {
    pub import_job_id: Option<Uuid>,
    pub ingest_path: String,
    pub transformation_log: Vec<String>,
    pub evidence_ref: Option<Uuid>,
}

/// Core entity types in the SENTINEL data model
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: Uuid,
    pub hostname: String,
    pub ip_addresses: Vec<String>,
    pub os_type: OsType,
    pub os_version: Option<String>,
    pub trust_score: TrustScore,
    pub last_seen: DateTime<Utc>,
    pub criticality_tier: CriticalityTier,
    pub is_internet_facing: bool,
    pub tags: Vec<Tag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub id: Uuid,
    pub principal_name: String,
    pub principal_type: PrincipalType,
    pub privilege_groups: Vec<String>,
    pub last_authenticated: Option<DateTime<Utc>>,
    pub risk_score: Option<f32>,
    pub is_service_account: bool,
    pub is_privileged: bool,
    pub mfa_status: bool,
    pub tags: Vec<Tag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: Uuid,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub trigger_event_refs: Vec<Uuid>,
    pub explanation_chain: String,
    pub status: AlertStatus,
    pub assigned_to: Option<String>,
    pub false_positive_probability: Option<f32>,
    pub created_at: DateTime<Utc>,
    pub suppressed: bool,
    pub escalated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Case {
    pub case_id: Uuid,
    pub title: String,
    pub description: String,
    pub status: CaseStatus,
    pub severity: Option<Severity>,
    pub created_by: String,
    pub assigned_to: Option<String>,
    pub opened_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub tags: Vec<Tag>,
    pub alert_refs: Vec<Uuid>,
    pub finding_refs: Vec<Uuid>,
    pub evidence_refs: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub finding_id: Uuid,
    pub title: String,
    pub description: String,
    pub tactic: Option<String>,
    pub technique: Option<String>,
    pub evidence_refs: Vec<Uuid>,
    pub analyst_confidence: Option<Confidence>,
    pub severity: Option<Severity>,
    pub status: AlertStatus,
    pub root_cause_hypothesis: Option<String>,
    pub impact_statement: Option<String>,
    pub recommended_actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub evidence_id: Uuid,
    pub artifact_type: String,
    pub hash_sha256: String,
    pub hash_md5: Option<String>,
    pub collected_at: DateTime<Utc>,
    pub collected_by: String,
    pub collection_method: String,
    pub storage_location: String,
    pub analyst_notes: Option<String>,
    pub is_immutable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub tl_event_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub event_ref: Uuid,
    pub phase: Option<String>,
    pub is_baseline_deviation: bool,
    pub causal_predecessors: Vec<Uuid>,
    pub causal_successors: Vec<Uuid>,
    pub annotation: Option<String>,
    pub significance_score: Option<f32>,
    pub host: String,
    pub user: Option<String>,
    pub display_label: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_normalized_event() {
        let host = HostInfo {
            hostname: "workstation-01".to_string(),
            ip: Some("192.168.1.10".to_string()),
            asset_id: None,
            os: OsType::Linux,
        };

        let actor = ActorInfo {
            user: Some("root".to_string()),
            uid: Some(0),
            ..Default::default()
        };

        let source = SourceInfo {
            source_type: SourceType::LinuxAudit,
            name: "auditd".to_string(),
            raw_event_id: Some("12345".to_string()),
            parser_version: "1.0.0".to_string(),
            collection_host: "workstation-01".to_string(),
        };

        let event = NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            host,
            actor,
            source,
        );

        assert_eq!(event.event_class, EventClass::Process);
        assert_eq!(event.event_type, EventType::ProcessStart);
        assert_eq!(event.schema_version, "1.0.0");
    }

    #[test]
    fn test_event_with_process_info() {
        let host = HostInfo {
            hostname: "srv-01".to_string(),
            ip: None,
            asset_id: None,
            os: OsType::Windows,
        };

        let source = SourceInfo {
            source_type: SourceType::WindowsEvtx,
            name: "Security".to_string(),
            raw_event_id: None,
            parser_version: "1.0.0".to_string(),
            collection_host: "srv-01".to_string(),
        };

        let process = ProcessInfo {
            pid: 1234,
            ppid: 567,
            process_id: Uuid::new_v4(),
            parent_process_id: Some(Uuid::new_v4()),
            executable: "powershell.exe".to_string(),
            command_line: "powershell.exe -enc AAAA".to_string(),
            working_directory: Some("C:\\Users\\admin".to_string()),
            start_time: Some(Utc::now()),
            file_hash_sha256: None,
            is_elevated: true,
            ancestry_depth: 3,
        };

        let event = NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            host,
            ActorInfo::default(),
            source,
        )
        .with_process(process);

        assert!(event.process.is_some());
        let p = event.process.unwrap();
        assert_eq!(p.pid, 1234);
        assert!(p.is_elevated);
    }

    #[test]
    fn test_severity_bounds() {
        assert!(Severity::new(0).is_none());
        assert!(Severity::new(1).is_some());
        assert!(Severity::new(10).is_some());
        assert!(Severity::new(11).is_none());
        assert!(Severity::new(9).unwrap().is_critical());
        assert!(!Severity::new(8).unwrap().is_critical());
    }

    #[test]
    fn test_confidence_bounds() {
        assert!(Confidence::new(-0.1).is_none());
        assert!(Confidence::new(0.0).is_some());
        assert!(Confidence::new(1.0).is_some());
        assert!(Confidence::new(1.1).is_none());
    }

    #[test]
    fn test_trust_score_bounds() {
        assert!(TrustScore::new(0).is_some());
        assert!(TrustScore::new(100).is_some());
        assert!(TrustScore::new(101).is_none());
        assert!(TrustScore::new(90).unwrap().is_high());
        assert!(TrustScore::new(30).unwrap().is_low());
    }

    #[test]
    fn test_event_serialization() {
        let host = HostInfo {
            hostname: "test".to_string(),
            ip: None,
            asset_id: None,
            os: OsType::Linux,
        };

        let source = SourceInfo {
            source_type: SourceType::Syslog,
            name: "syslog".to_string(),
            raw_event_id: None,
            parser_version: "1.0.0".to_string(),
            collection_host: "test".to_string(),
        };

        let event = NormalizedEvent::new(
            EventClass::Network,
            EventType::NetworkConnect,
            Utc::now(),
            host,
            ActorInfo::default(),
            source,
        );

        let json = serde_json::to_string(&event).unwrap();
        let deserialized: NormalizedEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.event_class, EventClass::Network);
    }
}

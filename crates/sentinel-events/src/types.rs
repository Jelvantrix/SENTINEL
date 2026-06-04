use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Operating system type for host identification
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum OsType {
    Linux,
    Windows,
    Macos,
    Unknown,
}

/// Classification of an event by domain
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum EventClass {
    Process,
    File,
    Network,
    Identity,
    Config,
    System,
    Alert,
}

/// Specific event types within each class
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum EventType {
    #[serde(rename = "process.start")]
    ProcessStart,
    #[serde(rename = "process.stop")]
    ProcessStop,
    #[serde(rename = "process.inject")]
    ProcessInject,
    #[serde(rename = "file.create")]
    FileCreate,
    #[serde(rename = "file.write")]
    FileWrite,
    #[serde(rename = "file.read")]
    FileRead,
    #[serde(rename = "file.delete")]
    FileDelete,
    #[serde(rename = "file.rename")]
    FileRename,
    #[serde(rename = "file.chmod")]
    FileChmod,
    #[serde(rename = "file.chown")]
    FileChown,
    #[serde(rename = "network.connect")]
    NetworkConnect,
    #[serde(rename = "network.listen")]
    NetworkListen,
    #[serde(rename = "network.dns")]
    NetworkDns,
    #[serde(rename = "network.close")]
    NetworkClose,
    #[serde(rename = "identity.login")]
    IdentityLogin,
    #[serde(rename = "identity.logout")]
    IdentityLogout,
    #[serde(rename = "identity.privilege_change")]
    IdentityPrivilegeChange,
    #[serde(rename = "identity.group_change")]
    IdentityGroupChange,
    #[serde(rename = "config.change")]
    ConfigChange,
    #[serde(rename = "system.boot")]
    SystemBoot,
    #[serde(rename = "system.shutdown")]
    SystemShutdown,
    #[serde(rename = "alert.triggered")]
    AlertTriggered,
}

/// File operation types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FileOperation {
    Create,
    Write,
    Read,
    Delete,
    Rename,
    Chmod,
    Chown,
}

/// Network protocol types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other,
}

/// Network flow direction
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FlowDirection {
    Inbound,
    Outbound,
    Internal,
}

/// Network flow state
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FlowState {
    Start,
    End,
    Snapshot,
}

/// Registry operation (Windows)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RegistryOperation {
    Create,
    Modify,
    Delete,
    Read,
}

/// Source type of collected data
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SourceType {
    LinuxAudit,
    WindowsEvtx,
    Syslog,
    Zeek,
    Procfs,
    Manual,
}

/// Severity levels (1-10)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Severity(u8);

impl Severity {
    pub fn new(value: u8) -> Option<Self> {
        if (1..=10).contains(&value) {
            Some(Self(value))
        } else {
            None
        }
    }

    pub fn value(&self) -> u8 {
        self.0
    }

    pub fn is_critical(&self) -> bool {
        self.0 >= 9
    }

    pub fn is_high(&self) -> bool {
        self.0 >= 7
    }
}

/// Confidence score (0.0 - 1.0)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, PartialOrd)]
pub struct Confidence(f32);

impl Confidence {
    pub fn new(value: f32) -> Option<Self> {
        if (0.0..=1.0).contains(&value) {
            Some(Self(value))
        } else {
            None
        }
    }

    pub fn value(&self) -> f32 {
        self.0
    }
}

/// Trust score (0-100)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrustScore(u8);

impl TrustScore {
    pub fn new(value: u8) -> Option<Self> {
        if value <= 100 {
            Some(Self(value))
        } else {
            None
        }
    }

    pub fn value(&self) -> u8 {
        self.0
    }

    pub fn is_high(&self) -> bool {
        self.0 > 80
    }

    pub fn is_low(&self) -> bool {
        self.0 < 40
    }
}

/// Retention policy for data lifecycle management
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RetentionPolicy {
    Hot,
    Warm,
    Cold,
    Permanent,
}

/// Provenance chain entry tracking data transformation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceEntry {
    pub step: String,
    pub timestamp: DateTime<Utc>,
    pub transformer: String,
}

/// Source reference for tracking data origin
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRef {
    pub source_type: SourceType,
    pub name: String,
    pub raw_event_id: Option<String>,
    pub parser_version: String,
    pub collection_host: String,
}

/// Trust score trend
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TrustTrend {
    Improving,
    Stable,
    Degrading,
}

/// Asset criticality tier (1-5)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CriticalityTier(u8);

impl CriticalityTier {
    pub fn new(value: u8) -> Option<Self> {
        if (1..=5).contains(&value) {
            Some(Self(value))
        } else {
            None
        }
    }

    pub fn value(&self) -> u8 {
        self.0
    }
}

/// Identity principal type
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalType {
    User,
    ServiceAccount,
    ApiKey,
    Certificate,
    Token,
}

/// Case status
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    Open,
    Active,
    Review,
    Closed,
    Archived,
}

/// Alert status
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    New,
    Acknowledged,
    Investigating,
    FalsePositive,
    Resolved,
    Escalated,
}

/// Response action type
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResponseActionType {
    Isolate,
    Quarantine,
    Block,
    Disable,
    Rollback,
    Restart,
    Custom,
}

/// Tag for classification
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Tag {
    pub id: Uuid,
    pub name: String,
    pub category: Option<String>,
    pub color: Option<String>,
    pub auto_generated: bool,
}

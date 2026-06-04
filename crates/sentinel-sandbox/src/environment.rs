//! Sandbox environment management — create, configure, and manage isolated analysis workspaces.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Sandbox environment configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Unique sandbox ID.
    pub sandbox_id: Uuid,
    /// Sandbox name.
    pub name: String,
    /// Operating system to emulate.
    pub os_type: SandboxOs,
    /// Memory allocation (MB).
    pub memory_mb: u32,
    /// Disk allocation (MB).
    pub disk_mb: u32,
    /// Network isolation mode.
    pub network_mode: NetworkMode,
    /// Maximum execution time (seconds).
    pub timeout_secs: u64,
    /// Enable full activity monitoring.
    pub monitoring_enabled: bool,
    /// Take automatic snapshots.
    pub auto_snapshot: bool,
    /// Snapshot interval (seconds).
    pub snapshot_interval_secs: u64,
}

/// Supported sandbox operating systems.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SandboxOs {
    /// Linux-based sandbox.
    Linux,
    /// Windows-based sandbox.
    Windows,
    /// macOS-based sandbox.
    MacOs,
    /// Minimal/bare-metal environment.
    Minimal,
}

/// Network isolation modes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NetworkMode {
    /// Fully isolated — no network access.
    Isolated,
    /// Simulated network — fake DNS, fake internet.
    Simulated,
    /// Monitored — real network but all traffic captured.
    Monitored,
    /// INetSim — simulated internet services.
    INetSim,
}

/// Sandbox state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SandboxState {
    /// Created but not started.
    Created,
    /// Starting up.
    Starting,
    /// Running.
    Running,
    /// Paused.
    Paused,
    /// Stopped normally.
    Stopped,
    /// Error state.
    Error(String),
}

/// Running sandbox instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInstance {
    /// Configuration.
    pub config: SandboxConfig,
    /// Current state.
    pub state: SandboxState,
    /// When the sandbox was created.
    pub created_at: DateTime<Utc>,
    /// When the sandbox was started.
    pub started_at: Option<DateTime<Utc>>,
    /// When the sandbox was stopped.
    pub stopped_at: Option<DateTime<Utc>>,
    /// Snapshots taken.
    pub snapshot_count: u32,
    /// Files analyzed.
    pub files_analyzed: Vec<String>,
    /// Alerts generated.
    pub alert_count: u32,
}

impl SandboxConfig {
    /// Create a default malware analysis sandbox.
    pub fn malware_analysis(name: &str) -> Self {
        Self {
            sandbox_id: Uuid::now_v7(),
            name: name.to_string(),
            os_type: SandboxOs::Linux,
            memory_mb: 2048,
            disk_mb: 10240,
            network_mode: NetworkMode::Simulated,
            timeout_secs: 300,
            monitoring_enabled: true,
            auto_snapshot: true,
            snapshot_interval_secs: 30,
        }
    }

    /// Create a forensic analysis sandbox.
    pub fn forensic_analysis(name: &str) -> Self {
        Self {
            sandbox_id: Uuid::now_v7(),
            name: name.to_string(),
            os_type: SandboxOs::Linux,
            memory_mb: 4096,
            disk_mb: 51200,
            network_mode: NetworkMode::Isolated,
            timeout_secs: 3600,
            monitoring_enabled: true,
            auto_snapshot: false,
            snapshot_interval_secs: 0,
        }
    }

    /// Create a secure browsing sandbox.
    pub fn secure_browsing(name: &str) -> Self {
        Self {
            sandbox_id: Uuid::now_v7(),
            name: name.to_string(),
            os_type: SandboxOs::Linux,
            memory_mb: 1024,
            disk_mb: 2048,
            network_mode: NetworkMode::Monitored,
            timeout_secs: 7200,
            monitoring_enabled: true,
            auto_snapshot: false,
            snapshot_interval_secs: 0,
        }
    }
}

impl SandboxInstance {
    /// Create a new sandbox instance from config.
    pub fn new(config: SandboxConfig) -> Self {
        Self {
            config, state: SandboxState::Created,
            created_at: Utc::now(), started_at: None, stopped_at: None,
            snapshot_count: 0, files_analyzed: Vec::new(), alert_count: 0,
        }
    }

    /// Start the sandbox.
    pub fn start(&mut self) {
        self.state = SandboxState::Running;
        self.started_at = Some(Utc::now());
    }

    /// Stop the sandbox.
    pub fn stop(&mut self) {
        self.state = SandboxState::Stopped;
        self.stopped_at = Some(Utc::now());
    }

    /// Record a file analysis.
    pub fn record_analysis(&mut self, file_path: &str) {
        self.files_analyzed.push(file_path.to_string());
    }

    /// Is the sandbox running?
    pub fn is_running(&self) -> bool {
        self.state == SandboxState::Running
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_malware_sandbox() {
        let config = SandboxConfig::malware_analysis("test-malware");
        assert_eq!(config.network_mode, NetworkMode::Simulated);
        assert!(config.monitoring_enabled);
        assert_eq!(config.memory_mb, 2048);
    }

    #[test]
    fn test_forensic_sandbox() {
        let config = SandboxConfig::forensic_analysis("test-forensic");
        assert_eq!(config.network_mode, NetworkMode::Isolated);
        assert_eq!(config.disk_mb, 51200);
    }

    #[test]
    fn test_sandbox_lifecycle() {
        let config = SandboxConfig::malware_analysis("lifecycle-test");
        let mut instance = SandboxInstance::new(config);
        assert_eq!(instance.state, SandboxState::Created);
        assert!(!instance.is_running());

        instance.start();
        assert!(instance.is_running());
        assert!(instance.started_at.is_some());

        instance.record_analysis("/tmp/malware.exe");
        assert_eq!(instance.files_analyzed.len(), 1);

        instance.stop();
        assert!(!instance.is_running());
        assert!(instance.stopped_at.is_some());
    }
}

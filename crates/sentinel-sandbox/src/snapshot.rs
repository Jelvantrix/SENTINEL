//! Snapshot and rollback — save and restore sandbox state for analysis comparison.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A sandbox snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    /// Snapshot ID.
    pub snapshot_id: Uuid,
    /// Sandbox ID this belongs to.
    pub sandbox_id: Uuid,
    /// Snapshot name.
    pub name: String,
    /// When the snapshot was taken.
    pub created_at: DateTime<Utc>,
    /// Type of snapshot.
    pub snapshot_type: SnapshotType,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Integrity hash.
    pub integrity_hash: String,
    /// File system diff from previous snapshot.
    pub fs_diff: Option<FileSystemDiff>,
    /// Process list at snapshot time.
    pub processes: Vec<ProcessSnapshot>,
    /// Network connections at snapshot time.
    pub network_connections: Vec<ConnectionSnapshot>,
}

/// Snapshot type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SnapshotType {
    /// Before analysis (clean state).
    PreAnalysis,
    /// During analysis (periodic).
    Periodic,
    /// Post analysis (final state).
    PostAnalysis,
    /// Manual snapshot.
    Manual,
}

/// File system diff between snapshots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSystemDiff {
    /// Files created.
    pub created: Vec<FileDiffEntry>,
    /// Files modified.
    pub modified: Vec<FileDiffEntry>,
    /// Files deleted.
    pub deleted: Vec<String>,
}

/// A file in the diff.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiffEntry {
    /// Path.
    pub path: String,
    /// Size.
    pub size: u64,
    /// SHA-256 hash.
    pub hash: String,
    /// Permissions.
    pub permissions: String,
}

/// Process state at snapshot time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    /// PID.
    pub pid: u32,
    /// Process name.
    pub name: String,
    /// Command line.
    pub command_line: String,
    /// Parent PID.
    pub ppid: u32,
    /// Memory usage (bytes).
    pub memory_bytes: u64,
}

/// Network connection at snapshot time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    /// Local address.
    pub local_addr: String,
    /// Remote address.
    pub remote_addr: String,
    /// State.
    pub state: String,
    /// PID.
    pub pid: u32,
}

/// Snapshot manager.
pub struct SnapshotManager {
    snapshots: Vec<Snapshot>,
}

impl SnapshotManager {
    /// Create a new snapshot manager.
    pub fn new() -> Self {
        Self { snapshots: Vec::new() }
    }

    /// Take a snapshot.
    pub fn take_snapshot(
        &mut self,
        sandbox_id: Uuid,
        name: &str,
        snapshot_type: SnapshotType,
        processes: Vec<ProcessSnapshot>,
        connections: Vec<ConnectionSnapshot>,
    ) -> Snapshot {
        let snapshot_id = Uuid::now_v7();
        let mut hasher = Sha256::new();
        hasher.update(format!("{snapshot_id}-{name}").as_bytes());
        let integrity_hash = format!("{:x}", hasher.finalize());

        let snapshot = Snapshot {
            snapshot_id, sandbox_id,
            name: name.to_string(),
            created_at: Utc::now(),
            snapshot_type,
            size_bytes: 0,
            integrity_hash,
            fs_diff: None,
            processes,
            network_connections: connections,
        };

        self.snapshots.push(snapshot.clone());
        snapshot
    }

    /// Compare two snapshots.
    pub fn compare(&self, before_id: &Uuid, after_id: &Uuid) -> Option<SnapshotComparison> {
        let before = self.snapshots.iter().find(|s| s.snapshot_id == *before_id)?;
        let after = self.snapshots.iter().find(|s| s.snapshot_id == *after_id)?;

        let new_processes: Vec<_> = after.processes.iter()
            .filter(|p| !before.processes.iter().any(|bp| bp.pid == p.pid && bp.name == p.name))
            .cloned()
            .collect();

        let new_connections: Vec<_> = after.network_connections.iter()
            .filter(|c| !before.network_connections.iter().any(|bc| bc.remote_addr == c.remote_addr))
            .cloned()
            .collect();

        Some(SnapshotComparison {
            before_id: *before_id,
            after_id: *after_id,
            new_processes,
            terminated_processes: before.processes.iter()
                .filter(|p| !after.processes.iter().any(|ap| ap.pid == p.pid))
                .cloned()
                .collect(),
            new_connections,
            fs_changes: after.fs_diff.clone(),
        })
    }

    /// Get all snapshots.
    pub fn snapshots(&self) -> &[Snapshot] {
        &self.snapshots
    }

    /// Get snapshot count.
    pub fn count(&self) -> usize {
        self.snapshots.len()
    }
}

impl Default for SnapshotManager {
    fn default() -> Self { Self::new() }
}

/// Comparison between two snapshots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotComparison {
    /// Before snapshot ID.
    pub before_id: Uuid,
    /// After snapshot ID.
    pub after_id: Uuid,
    /// New processes.
    pub new_processes: Vec<ProcessSnapshot>,
    /// Terminated processes.
    pub terminated_processes: Vec<ProcessSnapshot>,
    /// New network connections.
    pub new_connections: Vec<ConnectionSnapshot>,
    /// File system changes.
    pub fs_changes: Option<FileSystemDiff>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_lifecycle() {
        let mut manager = SnapshotManager::new();
        let sandbox_id = Uuid::now_v7();

        let s1 = manager.take_snapshot(
            sandbox_id, "pre-analysis", SnapshotType::PreAnalysis,
            vec![ProcessSnapshot { pid: 1, name: "init".to_string(), command_line: "/sbin/init".to_string(), ppid: 0, memory_bytes: 1024 }],
            Vec::new(),
        );

        let s2 = manager.take_snapshot(
            sandbox_id, "post-analysis", SnapshotType::PostAnalysis,
            vec![
                ProcessSnapshot { pid: 1, name: "init".to_string(), command_line: "/sbin/init".to_string(), ppid: 0, memory_bytes: 1024 },
                ProcessSnapshot { pid: 100, name: "malware".to_string(), command_line: "./malware".to_string(), ppid: 1, memory_bytes: 50_000 },
            ],
            vec![ConnectionSnapshot { local_addr: "10.0.0.1:12345".to_string(), remote_addr: "1.2.3.4:443".to_string(), state: "ESTABLISHED".to_string(), pid: 100 }],
        );

        assert_eq!(manager.count(), 2);

        let comparison = manager.compare(&s1.snapshot_id, &s2.snapshot_id).unwrap();
        assert_eq!(comparison.new_processes.len(), 1);
        assert_eq!(comparison.new_processes[0].name, "malware");
        assert_eq!(comparison.new_connections.len(), 1);
    }
}

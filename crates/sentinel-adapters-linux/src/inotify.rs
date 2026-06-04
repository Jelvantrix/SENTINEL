//! Live inotify-based file mutation monitoring.
//! Watches critical system paths for file create/modify/delete/rename events.

use crate::{AdapterError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sentinel_events::*;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Configuration for the inotify file watcher.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InotifyConfig {
    pub watch_paths: Vec<PathBuf>,
    pub recursive: bool,
    pub hash_on_change: bool,
    pub max_file_size_hash: u64,
    pub exclude_patterns: Vec<String>,
}

impl Default for InotifyConfig {
    fn default() -> Self {
        Self {
            watch_paths: vec![
                PathBuf::from("/etc"),
                PathBuf::from("/bin"),
                PathBuf::from("/sbin"),
                PathBuf::from("/usr/bin"),
                PathBuf::from("/usr/sbin"),
                PathBuf::from("/tmp"),
                PathBuf::from("/var/tmp"),
                PathBuf::from("/dev/shm"),
                PathBuf::from("/root"),
            ],
            recursive: true,
            hash_on_change: true,
            max_file_size_hash: 50 * 1024 * 1024, // 50MB
            exclude_patterns: Vec::new(),
        }
    }
}

/// Type of file event observed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileEventKind {
    Create,
    Modify,
    Delete,
    Rename,
    Chmod,
    Chown,
}

/// A captured file mutation event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEvent {
    pub event_id: Uuid,
    pub kind: FileEventKind,
    pub path: PathBuf,
    pub old_path: Option<PathBuf>,
    pub sha256: Option<String>,
    pub file_size: Option<u64>,
    pub permissions: Option<u32>,
    pub responsible_pid: Option<u32>,
    pub responsible_process: Option<String>,
    pub entropy: Option<f64>,
    pub timestamp: chrono::DateTime<Utc>,
}

/// File entropy calculator for detecting packed/encrypted files.
pub fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &byte in data {
        freq[byte as usize] += 1;
    }
    let len = data.len() as f64;
    freq.iter()
        .filter(|&&f| f > 0)
        .map(|&f| {
            let p = f as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Compute SHA-256 hash of a file if it's readable and under size limit.
pub fn hash_file(path: &Path, max_size: u64) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > max_size || !metadata.is_file() {
        return None;
    }
    let data = std::fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Some(format!("{:x}", hasher.finalize()))
}

/// Attempt to find which process has a file open via /proc/*/fd.
pub fn find_responsible_process(path: &Path) -> Option<(u32, String)> {
    let path_str = path.to_string_lossy();
    let proc_dir = std::fs::read_dir("/proc").ok()?;
    for entry in proc_dir.flatten() {
        let pid_str = entry.file_name().to_string_lossy().to_string();
        if let Ok(pid) = pid_str.parse::<u32>() {
            let fd_dir = format!("/proc/{}/fd", pid);
            if let Ok(fds) = std::fs::read_dir(&fd_dir) {
                for fd in fds.flatten() {
                    if let Ok(link) = std::fs::read_link(fd.path()) {
                        if link.to_string_lossy() == path_str {
                            let comm_path = format!("/proc/{}/comm", pid);
                            let name = std::fs::read_to_string(comm_path)
                                .unwrap_or_default()
                                .trim()
                                .to_string();
                            return Some((pid, name));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Convert a FileEvent into a NormalizedEvent.
pub fn file_event_to_normalized(event: &FileEvent) -> NormalizedEvent {
    let event_type = match event.kind {
        FileEventKind::Create => EventType::FileCreate,
        FileEventKind::Modify => EventType::FileWrite,
        FileEventKind::Delete => EventType::FileDelete,
        FileEventKind::Rename => EventType::FileRename,
        FileEventKind::Chmod => EventType::FileChmod,
        FileEventKind::Chown => EventType::FileChown,
    };

    let file_op = match event.kind {
        FileEventKind::Create => FileOperation::Create,
        FileEventKind::Modify => FileOperation::Write,
        FileEventKind::Delete => FileOperation::Delete,
        FileEventKind::Rename => FileOperation::Rename,
        FileEventKind::Chmod => FileOperation::Chmod,
        FileEventKind::Chown => FileOperation::Chown,
    };

    let host = HostInfo {
        hostname: hostname(),
        ip: None,
        asset_id: None,
        os: OsType::Linux,
    };

    let actor = ActorInfo {
        user: event.responsible_process.clone(),
        uid: event.responsible_pid,
        ..Default::default()
    };

    let source = SourceInfo {
        source_type: SourceType::LinuxAudit,
        name: "inotify".to_string(),
        raw_event_id: Some(event.event_id.to_string()),
        parser_version: "1.0.0".to_string(),
        collection_host: hostname(),
    };

    let file_info = FileInfo {
        path: event.path.to_string_lossy().to_string(),
        operation: file_op,
        hash_sha256: event.sha256.clone(),
        size_bytes: event.file_size,
        is_executable: event.permissions.map_or(false, |p| p & 0o111 != 0),
    };

    NormalizedEvent::new(EventClass::File, event_type, event.timestamp, host, actor, source)
        .with_file(file_info)
}

/// Check if a path is in a high-risk staging area.
pub fn is_high_risk_path(path: &Path) -> bool {
    let high_risk = ["/tmp", "/var/tmp", "/dev/shm"];
    let path_str = path.to_string_lossy();
    high_risk.iter().any(|hr| path_str.starts_with(hr))
}

/// Check if a path matches any exclude pattern.
pub fn should_exclude(path: &Path, patterns: &[String]) -> bool {
    let path_str = path.to_string_lossy();
    patterns.iter().any(|p| path_str.contains(p))
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "unknown".to_string())
        .trim()
        .to_string()
}

/// Scan a directory for current file state (for baseline building).
pub fn scan_directory(path: &Path, config: &InotifyConfig) -> Result<Vec<FileEvent>> {
    let mut events = Vec::new();
    let entries = std::fs::read_dir(path)
        .map_err(|e| AdapterError::Read(format!("Cannot read {}: {}", path.display(), e)))?;

    for entry in entries.flatten() {
        let entry_path = entry.path();
        if should_exclude(&entry_path, &config.exclude_patterns) {
            continue;
        }

        if entry_path.is_file() {
            let sha256 = if config.hash_on_change {
                hash_file(&entry_path, config.max_file_size_hash)
            } else {
                None
            };

            let metadata = std::fs::metadata(&entry_path).ok();
            let file_size = metadata.as_ref().map(|m| m.len());

            events.push(FileEvent {
                event_id: Uuid::new_v4(),
                kind: FileEventKind::Create,
                path: entry_path,
                old_path: None,
                sha256,
                file_size,
                permissions: None,
                responsible_pid: None,
                responsible_process: None,
                entropy: None,
                timestamp: Utc::now(),
            });
        } else if entry_path.is_dir() && config.recursive {
            if let Ok(sub_events) = scan_directory(&entry_path, config) {
                events.extend(sub_events);
            }
        }
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_calculation() {
        let uniform: Vec<u8> = (0..=255).collect();
        let entropy = calculate_entropy(&uniform);
        assert!(entropy > 7.9, "Uniform distribution should have ~8.0 entropy");

        let zeros = vec![0u8; 1000];
        let zero_entropy = calculate_entropy(&zeros);
        assert!(
            zero_entropy < 0.01,
            "All-zero data should have ~0 entropy"
        );
    }

    #[test]
    fn test_high_risk_path() {
        assert!(is_high_risk_path(Path::new("/tmp/evil.sh")));
        assert!(is_high_risk_path(Path::new("/dev/shm/payload")));
        assert!(!is_high_risk_path(Path::new("/usr/bin/ls")));
    }

    #[test]
    fn test_should_exclude() {
        let patterns = vec![".log".to_string(), "cache".to_string()];
        assert!(should_exclude(Path::new("/var/log/syslog.log"), &patterns));
        assert!(should_exclude(Path::new("/home/user/.cache/file"), &patterns));
        assert!(!should_exclude(Path::new("/etc/passwd"), &patterns));
    }

    #[test]
    fn test_file_event_to_normalized() {
        let event = FileEvent {
            event_id: Uuid::new_v4(),
            kind: FileEventKind::Create,
            path: PathBuf::from("/tmp/test.sh"),
            old_path: None,
            sha256: Some("abc123".to_string()),
            file_size: Some(1024),
            permissions: Some(0o755),
            responsible_pid: Some(1234),
            responsible_process: Some("bash".to_string()),
            entropy: Some(7.5),
            timestamp: Utc::now(),
        };

        let normalized = file_event_to_normalized(&event);
        assert_eq!(normalized.event_type, EventType::FileCreate);
        assert_eq!(normalized.event_class, EventClass::File);
    }

    #[test]
    fn test_default_config() {
        let config = InotifyConfig::default();
        assert!(config.watch_paths.contains(&PathBuf::from("/etc")));
        assert!(config.watch_paths.contains(&PathBuf::from("/tmp")));
        assert!(config.hash_on_change);
        assert!(config.recursive);
    }
}

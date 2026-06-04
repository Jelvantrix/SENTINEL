//! Volume Shadow Copy interrogation — enumerates, diffs, and recovers from VSS snapshots.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

/// A discovered Volume Shadow Copy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowCopy {
    pub id: Uuid,
    pub creation_time: DateTime<Utc>,
    pub volume: String,
    pub shadow_path: PathBuf,
    pub size_bytes: u64,
    pub provider: String,
}

/// Difference between a shadow copy file and current state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiff {
    pub path: PathBuf,
    pub diff_type: DiffType,
    pub shadow_size: Option<u64>,
    pub current_size: Option<u64>,
    pub shadow_hash: Option<String>,
    pub current_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiffType {
    Added,
    Modified,
    Deleted,
    PermissionChanged,
}

/// A file recovered from a shadow copy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveredFile {
    pub original_path: PathBuf,
    pub recovery_path: PathBuf,
    pub shadow_id: Uuid,
    pub sha256: String,
    pub size: u64,
    pub recovered_at: DateTime<Utc>,
}

/// Shadow copy deletion event — ransomware indicator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowDeletionIndicator {
    pub command: String,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub timestamp: DateTime<Utc>,
    pub confidence: f64,
    pub description: String,
}

/// VSS interrogator for shadow copy analysis.
pub struct VssInterrogator;

impl VssInterrogator {
    pub fn new() -> Self {
        Self
    }

    /// Check if a command line indicates shadow copy deletion (ransomware indicator).
    pub fn detect_shadow_deletion(&self, command_line: &str) -> Option<ShadowDeletionIndicator> {
        let suspicious_patterns = [
            ("vssadmin delete shadows", 0.95),
            ("vssadmin.exe delete shadows", 0.95),
            ("wmic shadowcopy delete", 0.9),
            ("bcdedit /set {default} recoveryenabled no", 0.85),
            ("bcdedit /set {default} bootstatuspolicy ignoreallfailures", 0.85),
            ("wbadmin delete catalog", 0.9),
            ("wbadmin delete systemstatebackup", 0.9),
        ];

        let lower = command_line.to_lowercase();
        for (pattern, confidence) in &suspicious_patterns {
            if lower.contains(pattern) {
                return Some(ShadowDeletionIndicator {
                    command: command_line.to_string(),
                    process_name: None,
                    pid: None,
                    timestamp: Utc::now(),
                    confidence: *confidence,
                    description: format!(
                        "Shadow copy / backup deletion detected: matches pattern '{}'",
                        pattern
                    ),
                });
            }
        }
        None
    }

    /// Compare two file inventories to find differences.
    pub fn diff_inventories(
        &self,
        shadow_files: &[(PathBuf, u64, String)],
        current_files: &[(PathBuf, u64, String)],
    ) -> Vec<FileDiff> {
        let mut diffs = Vec::new();
        let shadow_map: std::collections::HashMap<&PathBuf, (&u64, &String)> = shadow_files
            .iter()
            .map(|(p, s, h)| (p, (s, h)))
            .collect();
        let current_map: std::collections::HashMap<&PathBuf, (&u64, &String)> = current_files
            .iter()
            .map(|(p, s, h)| (p, (s, h)))
            .collect();

        // Files in shadow but not current (deleted)
        for (path, (size, hash)) in &shadow_map {
            if !current_map.contains_key(path) {
                diffs.push(FileDiff {
                    path: (*path).clone(),
                    diff_type: DiffType::Deleted,
                    shadow_size: Some(**size),
                    current_size: None,
                    shadow_hash: Some((*hash).clone()),
                    current_hash: None,
                });
            }
        }

        // Files in current but not shadow (added)
        for (path, (size, hash)) in &current_map {
            if !shadow_map.contains_key(path) {
                diffs.push(FileDiff {
                    path: (*path).clone(),
                    diff_type: DiffType::Added,
                    shadow_size: None,
                    current_size: Some(**size),
                    shadow_hash: None,
                    current_hash: Some((*hash).clone()),
                });
            }
        }

        // Files in both but different (modified)
        for (path, (s_size, s_hash)) in &shadow_map {
            if let Some((c_size, c_hash)) = current_map.get(path) {
                if s_hash != c_hash {
                    diffs.push(FileDiff {
                        path: (*path).clone(),
                        diff_type: DiffType::Modified,
                        shadow_size: Some(**s_size),
                        current_size: Some(**c_size),
                        shadow_hash: Some((*s_hash).clone()),
                        current_hash: Some((*c_hash).clone()),
                    });
                }
            }
        }

        diffs
    }
}

impl Default for VssInterrogator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_shadow_deletion() {
        let vss = VssInterrogator::new();
        let result = vss.detect_shadow_deletion("vssadmin delete shadows /all /quiet");
        assert!(result.is_some());
        assert!(result.unwrap().confidence > 0.9);
    }

    #[test]
    fn test_no_false_positive() {
        let vss = VssInterrogator::new();
        let result = vss.detect_shadow_deletion("notepad.exe document.txt");
        assert!(result.is_none());
    }

    #[test]
    fn test_diff_inventories() {
        let vss = VssInterrogator::new();
        let shadow = vec![
            (PathBuf::from("/etc/passwd"), 1024u64, "hash1".to_string()),
            (PathBuf::from("/etc/deleted"), 512u64, "hash2".to_string()),
        ];
        let current = vec![
            (PathBuf::from("/etc/passwd"), 1024u64, "hash1_mod".to_string()),
            (PathBuf::from("/etc/newfile"), 256u64, "hash3".to_string()),
        ];
        let diffs = vss.diff_inventories(&shadow, &current);
        assert_eq!(diffs.len(), 3); // modified + deleted + added
    }
}

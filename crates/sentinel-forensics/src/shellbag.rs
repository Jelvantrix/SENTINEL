//! Windows Shellbag forensics — reconstructs folder access history from registry.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellbagEntry {
    pub path: String,
    pub access_time: Option<DateTime<Utc>>,
    pub creation_time: Option<DateTime<Utc>>,
    pub modified_time: Option<DateTime<Utc>>,
    pub entry_type: ShellbagType,
    pub mru_position: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShellbagType {
    Directory, Drive, NetworkShare, ControlPanel, ZipFolder, Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderAccessEvent {
    pub path: String,
    pub access_time: DateTime<Utc>,
    pub is_suspicious: bool,
    pub suspicion_reason: Option<String>,
}

pub struct ShellbagParser;

impl ShellbagParser {
    pub fn new() -> Self { Self }

    /// Identify suspicious folder access patterns.
    pub fn identify_suspicious(&self, entries: &[ShellbagEntry]) -> Vec<FolderAccessEvent> {
        let suspicious_paths = [
            "\\Removable", "\\Network", "\\\\", "USB",
            "Recycle.Bin", ".ssh", ".gnupg", "AppData\\Local\\Temp",
        ];

        entries.iter()
            .filter_map(|e| {
                let timestamp = e.access_time?;
                let is_suspicious = suspicious_paths.iter().any(|sp| e.path.contains(sp));
                let reason = if is_suspicious {
                    Some(format!("Access to sensitive path: {}", e.path))
                } else { None };

                Some(FolderAccessEvent {
                    path: e.path.clone(),
                    access_time: timestamp,
                    is_suspicious,
                    suspicion_reason: reason,
                })
            })
            .collect()
    }
}

impl Default for ShellbagParser {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suspicious_path_detection() {
        let parser = ShellbagParser::new();
        let entries = vec![
            ShellbagEntry {
                path: "C:\\Users\\test\\Desktop".to_string(),
                access_time: Some(Utc::now()),
                creation_time: None, modified_time: None,
                entry_type: ShellbagType::Directory, mru_position: 0,
            },
            ShellbagEntry {
                path: "\\\\fileserver\\secrets".to_string(),
                access_time: Some(Utc::now()),
                creation_time: None, modified_time: None,
                entry_type: ShellbagType::NetworkShare, mru_position: 1,
            },
        ];
        let results = parser.identify_suspicious(&entries);
        assert_eq!(results.len(), 2);
        assert!(!results[0].is_suspicious);
        assert!(results[1].is_suspicious);
    }
}

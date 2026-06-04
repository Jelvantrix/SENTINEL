//! Windows Jump List and LNK file forensics.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JumpListEntry {
    pub application_id: String,
    pub target_path: PathBuf,
    pub access_time: Option<DateTime<Utc>>,
    pub creation_time: Option<DateTime<Utc>>,
    pub pin_status: PinStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PinStatus { Pinned, Recent, Frequent, Unknown }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LnkRecord {
    pub link_path: PathBuf,
    pub target_path: Option<PathBuf>,
    pub arguments: Option<String>,
    pub working_dir: Option<PathBuf>,
    pub icon_location: Option<PathBuf>,
    pub creation_time: Option<DateTime<Utc>>,
    pub modified_time: Option<DateTime<Utc>>,
    pub access_time: Option<DateTime<Utc>>,
    pub file_size: u64,
    pub volume_serial: Option<String>,
    pub drive_type: Option<String>,
    pub network_share: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaliciousLnkIndicator {
    pub link_path: PathBuf,
    pub indicator_type: MaliciousLnkType,
    pub confidence: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MaliciousLnkType {
    UnusualTarget, HiddenArguments, SuspiciousIcon, RemoteTarget,
}

pub struct JumpListParser;

impl JumpListParser {
    pub fn new() -> Self { Self }

    /// Detect potentially malicious LNK files.
    pub fn detect_malicious_lnk(&self, record: &LnkRecord) -> Option<MaliciousLnkIndicator> {
        // Check for suspicious target paths
        if let Some(ref target) = record.target_path {
            let target_str = target.to_string_lossy().to_lowercase();
            let suspicious_targets = [
                "powershell", "cmd.exe", "mshta", "wscript", "cscript",
                "rundll32", "regsvr32", "certutil", "bitsadmin",
            ];
            if suspicious_targets.iter().any(|st| target_str.contains(st)) {
                if let Some(ref args) = record.arguments {
                    if args.contains("http") || args.contains("-enc") || args.contains("-e ") {
                        return Some(MaliciousLnkIndicator {
                            link_path: record.link_path.clone(),
                            indicator_type: MaliciousLnkType::HiddenArguments,
                            confidence: 0.8,
                            description: format!("LNK targets {} with suspicious arguments", target_str),
                        });
                    }
                }
                return Some(MaliciousLnkIndicator {
                    link_path: record.link_path.clone(),
                    indicator_type: MaliciousLnkType::UnusualTarget,
                    confidence: 0.5,
                    description: format!("LNK targets scripting engine: {}", target_str),
                });
            }
        }

        // Check for remote targets
        if record.network_share.is_some() {
            return Some(MaliciousLnkIndicator {
                link_path: record.link_path.clone(),
                indicator_type: MaliciousLnkType::RemoteTarget,
                confidence: 0.4,
                description: "LNK points to network share".to_string(),
            });
        }

        None
    }
}

impl Default for JumpListParser {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_malicious_lnk_detection() {
        let parser = JumpListParser::new();
        let lnk = LnkRecord {
            link_path: PathBuf::from("C:\\Users\\test\\Desktop\\invoice.lnk"),
            target_path: Some(PathBuf::from("C:\\Windows\\System32\\cmd.exe")),
            arguments: Some("/c powershell -enc SGVsbG8=".to_string()),
            working_dir: None, icon_location: None,
            creation_time: None, modified_time: None, access_time: None,
            file_size: 0, volume_serial: None, drive_type: None, network_share: None,
        };
        let result = parser.detect_malicious_lnk(&lnk);
        assert!(result.is_some());
        assert_eq!(result.unwrap().indicator_type, MaliciousLnkType::HiddenArguments);
    }
}

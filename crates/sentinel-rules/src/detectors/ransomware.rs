//! Ransomware behavior detection via file operation pattern analysis.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Ransomware indicator types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RansomwareIndicator {
    /// Mass file rename with common ransomware extensions.
    MassRename,
    /// High-entropy file writes (encrypted content).
    HighEntropyWrites,
    /// Ransom note creation.
    RansomNoteCreated,
    /// Shadow copy deletion.
    ShadowCopyDeletion,
    /// Mass file deletion.
    MassDeletion,
    /// Known ransomware extension.
    KnownExtension(String),
    /// Rapid successive file operations.
    RapidOperations,
}

/// Ransomware detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RansomwareAlert {
    /// Detected indicators.
    pub indicators: Vec<RansomwareIndicator>,
    /// Overall confidence (0.0–1.0).
    pub confidence: f64,
    /// Affected file count.
    pub affected_files: usize,
    /// Responsible process if identified.
    pub process_name: Option<String>,
    /// Process ID.
    pub pid: Option<u32>,
}

/// Known ransomware file extensions.
pub fn known_ransomware_extensions() -> Vec<&'static str> {
    vec![
        ".encrypted", ".locked", ".crypto", ".crypt", ".enc",
        ".locky", ".cerber", ".zepto", ".odin", ".thor",
        ".zzzzz", ".micro", ".wncry", ".wcry", ".wannacry",
        ".gandcrab", ".hermes", ".ryuk", ".conti", ".revil",
        ".sodinokibi", ".maze", ".egregor", ".darkside", ".blackmatter",
        ".lockbit", ".hive", ".karakurt", ".blackcat", ".alphv",
    ]
}

/// Known ransom note filenames.
pub fn ransom_note_patterns() -> Vec<&'static str> {
    vec![
        "readme.txt", "how_to_decrypt", "decrypt_instructions",
        "ransom_note", "!readme!", "restore_files", "help_decrypt",
        "your_files_are_encrypted", "recovery_key", "decrypt_your_files",
    ]
}

/// Ransomware behavior tracker.
pub struct RansomwareDetector {
    /// File operations per process within tracking window.
    ops_per_process: HashMap<u32, Vec<FileOp>>,
    /// Threshold for mass operation detection.
    mass_threshold: usize,
}

#[derive(Debug, Clone)]
struct FileOp {
    path: String,
    op_type: FileOpType,
    entropy: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FileOpType { Create, Write, Rename, Delete }

impl RansomwareDetector {
    /// Create a new detector with default thresholds.
    pub fn new() -> Self {
        Self { ops_per_process: HashMap::new(), mass_threshold: 50 }
    }

    /// Record a file operation and check for ransomware patterns.
    pub fn record_file_op(&mut self, pid: u32, path: &str, op: &str, entropy: Option<f64>) -> Option<RansomwareAlert> {
        let op_type = match op {
            "create" => FileOpType::Create,
            "write" => FileOpType::Write,
            "rename" => FileOpType::Rename,
            "delete" => FileOpType::Delete,
            _ => return None,
        };

        self.ops_per_process.entry(pid).or_default().push(FileOp {
            path: path.to_string(), op_type, entropy,
        });

        self.analyze(pid)
    }

    fn analyze(&self, pid: u32) -> Option<RansomwareAlert> {
        let ops = self.ops_per_process.get(&pid)?;
        if ops.len() < self.mass_threshold { return None; }

        let mut indicators = Vec::new();

        let rename_count = ops.iter().filter(|o| o.op_type == FileOpType::Rename).count();
        if rename_count > self.mass_threshold / 2 { indicators.push(RansomwareIndicator::MassRename); }

        let high_entropy = ops.iter().filter(|o| o.entropy.map_or(false, |e| e > 7.5)).count();
        if high_entropy > 10 { indicators.push(RansomwareIndicator::HighEntropyWrites); }

        let delete_count = ops.iter().filter(|o| o.op_type == FileOpType::Delete).count();
        if delete_count > self.mass_threshold / 2 { indicators.push(RansomwareIndicator::MassDeletion); }

        for ext in known_ransomware_extensions() {
            if ops.iter().any(|o| o.path.ends_with(ext)) {
                indicators.push(RansomwareIndicator::KnownExtension(ext.to_string()));
                break;
            }
        }

        for note in ransom_note_patterns() {
            if ops.iter().any(|o| o.path.to_lowercase().contains(note)) {
                indicators.push(RansomwareIndicator::RansomNoteCreated);
                break;
            }
        }

        if indicators.is_empty() {
            indicators.push(RansomwareIndicator::RapidOperations);
        }

        let confidence = f64::min(indicators.len() as f64 * 0.25, 1.0);
        Some(RansomwareAlert {
            indicators, confidence, affected_files: ops.len(),
            process_name: None, pid: Some(pid),
        })
    }
}

impl Default for RansomwareDetector {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_known_extensions() { assert!(known_ransomware_extensions().len() >= 25); }

    #[test]
    fn test_ransom_notes() { assert!(ransom_note_patterns().len() >= 8); }

    #[test]
    fn test_mass_detection() {
        let mut det = RansomwareDetector::new();
        for i in 0..60 {
            det.record_file_op(100, &format!("/data/file{i}.encrypted"), "rename", Some(7.8));
        }
        let alert = det.analyze(100);
        assert!(alert.is_some());
        let alert = alert.unwrap();
        assert!(!alert.indicators.is_empty());
        assert!(alert.confidence > 0.2);
    }
}

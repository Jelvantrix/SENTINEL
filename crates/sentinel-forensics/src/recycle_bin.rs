//! Windows Recycle Bin forensics — parses $I/$R files for deletion tracking.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedFileRecord {
    pub original_path: PathBuf,
    pub deletion_time: Option<DateTime<Utc>>,
    pub file_size: u64,
    pub recycle_bin_path: PathBuf,
    pub user_sid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MassDeletionEvent {
    pub file_count: usize,
    pub total_size: u64,
    pub time_window_seconds: i64,
    pub deleted_types: Vec<String>,
    pub confidence: f64,
    pub description: String,
}

pub struct RecycleBinParser;

impl RecycleBinParser {
    pub fn new() -> Self { Self }

    /// Detect mass deletion events (potential ransomware precursor).
    pub fn detect_mass_deletion(&self, records: &[DeletedFileRecord], window_seconds: i64) -> Option<MassDeletionEvent> {
        if records.len() < 10 { return None; }

        let mut timed: Vec<&DeletedFileRecord> = records.iter()
            .filter(|r| r.deletion_time.is_some())
            .collect();
        timed.sort_by_key(|r| r.deletion_time.unwrap());

        if timed.len() < 10 { return None; }

        // Sliding window for mass deletion
        let mut max_count = 0;
        for i in 0..timed.len() {
            let window_end = timed[i].deletion_time.unwrap() + chrono::Duration::seconds(window_seconds);
            let count = timed[i..].iter()
                .take_while(|r| r.deletion_time.unwrap() <= window_end)
                .count();
            max_count = max_count.max(count);
        }

        if max_count >= 50 {
            let exts: std::collections::HashSet<String> = records.iter()
                .filter_map(|r| {
                    r.original_path.extension()
                        .map(|e| e.to_string_lossy().to_lowercase())
                })
                .collect();

            Some(MassDeletionEvent {
                file_count: max_count,
                total_size: records.iter().map(|r| r.file_size).sum(),
                time_window_seconds: window_seconds,
                deleted_types: exts.into_iter().collect(),
                confidence: (max_count as f64 / 100.0).min(1.0),
                description: format!("{} files deleted within {} seconds", max_count, window_seconds),
            })
        } else {
            None
        }
    }
}

impl Default for RecycleBinParser {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mass_deletion_detection() {
        let parser = RecycleBinParser::new();
        let now = Utc::now();
        let records: Vec<DeletedFileRecord> = (0..60).map(|i| DeletedFileRecord {
            original_path: PathBuf::from(format!("C:\\docs\\file{}.docx", i)),
            deletion_time: Some(now + chrono::Duration::seconds(i)),
            file_size: 1024,
            recycle_bin_path: PathBuf::from(format!("$R{:06}", i)),
            user_sid: None,
        }).collect();
        let result = parser.detect_mass_deletion(&records, 120);
        assert!(result.is_some());
        assert!(result.unwrap().file_count >= 50);
    }

    #[test]
    fn test_no_mass_deletion() {
        let parser = RecycleBinParser::new();
        let records: Vec<DeletedFileRecord> = (0..5).map(|i| DeletedFileRecord {
            original_path: PathBuf::from(format!("file{}.txt", i)),
            deletion_time: Some(Utc::now()),
            file_size: 100,
            recycle_bin_path: PathBuf::from(format!("$R{}", i)),
            user_sid: None,
        }).collect();
        assert!(parser.detect_mass_deletion(&records, 60).is_none());
    }
}

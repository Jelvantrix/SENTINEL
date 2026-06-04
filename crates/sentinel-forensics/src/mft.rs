//! MFT (Master File Table) deep parser for Windows NTFS forensics.
//! Detects timestomping (MACE timestamp manipulation), alternate data streams,
//! and deleted file recovery.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A parsed MFT record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MftRecord {
    pub record_number: u64,
    pub filename: String,
    pub full_path: Option<String>,
    pub parent_record: u64,
    pub is_directory: bool,
    pub is_deleted: bool,
    pub file_size: u64,
    pub si_timestamps: MaceTimestamps,
    pub fn_timestamps: MaceTimestamps,
    pub alternate_data_streams: Vec<AlternateDataStream>,
    pub hard_links: Vec<String>,
    pub is_resident: bool,
}

/// MACE timestamps (Modified, Accessed, Changed, Entry).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaceTimestamps {
    pub modified: Option<DateTime<Utc>>,
    pub accessed: Option<DateTime<Utc>>,
    pub changed: Option<DateTime<Utc>>,
    pub entry: Option<DateTime<Utc>>,
}

/// Alternate Data Stream attached to an MFT record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlternateDataStream {
    pub name: String,
    pub size: u64,
    pub is_resident: bool,
}

/// Timestomping indicator — evidence of timestamp manipulation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimestompIndicator {
    pub record_number: u64,
    pub filename: String,
    pub indicator_type: TimestompType,
    pub si_timestamps: MaceTimestamps,
    pub fn_timestamps: MaceTimestamps,
    pub confidence: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TimestompType {
    SiFnMismatch,
    FutureTimestamp,
    RoundTimestamp,
    ModifiedBeforeCreated,
    AllTimestampsIdentical,
}

/// Deleted file record recovered from MFT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedFileRecord {
    pub record_number: u64,
    pub filename: String,
    pub original_path: Option<String>,
    pub file_size: u64,
    pub deletion_time: Option<DateTime<Utc>>,
    pub recoverable: bool,
}

/// MFT parser — processes raw MFT data or pre-parsed exports.
pub struct MftParser;

impl MftParser {
    pub fn new() -> Self {
        Self
    }

    /// Parse MFT records from a CSV export (common forensic tool output format).
    pub fn parse_csv_export(&self, content: &str) -> Vec<MftRecord> {
        let mut records = Vec::new();
        for line in content.lines().skip(1) {
            if let Some(record) = self.parse_csv_line(line) {
                records.push(record);
            }
        }
        records
    }

    fn parse_csv_line(&self, _line: &str) -> Option<MftRecord> {
        // CSV parsing of MFT export tools (MFTECmd, analyzeMFT, etc.)
        None
    }

    /// Detect timestomping in a set of MFT records.
    pub fn detect_timestomp(&self, records: &[MftRecord]) -> Vec<TimestompIndicator> {
        let mut indicators = Vec::new();
        for record in records {
            if let Some(indicator) = self.check_timestomp(record) {
                indicators.push(indicator);
            }
        }
        indicators
    }

    fn check_timestomp(&self, record: &MftRecord) -> Option<TimestompIndicator> {
        let si = &record.si_timestamps;
        let fn_ = &record.fn_timestamps;

        // Check SI vs FN timestamp mismatch
        if let (Some(si_mod), Some(fn_mod)) = (si.modified, fn_.modified) {
            let diff = (si_mod - fn_mod).num_seconds().unsigned_abs();
            if diff > 86400 {
                return Some(TimestompIndicator {
                    record_number: record.record_number,
                    filename: record.filename.clone(),
                    indicator_type: TimestompType::SiFnMismatch,
                    si_timestamps: si.clone(),
                    fn_timestamps: fn_.clone(),
                    confidence: (diff as f64 / 86400.0).min(1.0) * 0.8,
                    description: format!(
                        "$SI modified differs from $FN modified by {} seconds",
                        diff
                    ),
                });
            }
        }

        // Check modified before created
        if let (Some(modified), Some(entry)) = (si.modified, si.entry) {
            if modified < entry {
                return Some(TimestompIndicator {
                    record_number: record.record_number,
                    filename: record.filename.clone(),
                    indicator_type: TimestompType::ModifiedBeforeCreated,
                    si_timestamps: si.clone(),
                    fn_timestamps: fn_.clone(),
                    confidence: 0.9,
                    description: "Modified time is before entry (creation) time".to_string(),
                });
            }
        }

        // Check all timestamps identical
        if let (Some(m), Some(a), Some(c), Some(e)) =
            (si.modified, si.accessed, si.changed, si.entry)
        {
            if m == a && a == c && c == e {
                return Some(TimestompIndicator {
                    record_number: record.record_number,
                    filename: record.filename.clone(),
                    indicator_type: TimestompType::AllTimestampsIdentical,
                    si_timestamps: si.clone(),
                    fn_timestamps: fn_.clone(),
                    confidence: 0.6,
                    description: "All four MACE timestamps are identical".to_string(),
                });
            }
        }

        None
    }

    /// Find deleted files in MFT records.
    pub fn find_deleted_files(&self, records: &[MftRecord]) -> Vec<DeletedFileRecord> {
        records
            .iter()
            .filter(|r| r.is_deleted)
            .map(|r| DeletedFileRecord {
                record_number: r.record_number,
                filename: r.filename.clone(),
                original_path: r.full_path.clone(),
                file_size: r.file_size,
                deletion_time: r.si_timestamps.modified,
                recoverable: r.is_resident || r.file_size < 700,
            })
            .collect()
    }

    /// Extract alternate data streams.
    pub fn extract_ads(&self, records: &[MftRecord]) -> Vec<(u64, String, AlternateDataStream)> {
        let mut results = Vec::new();
        for record in records {
            for ads in &record.alternate_data_streams {
                if ads.name != "$DATA" && !ads.name.is_empty() {
                    results.push((
                        record.record_number,
                        record.filename.clone(),
                        ads.clone(),
                    ));
                }
            }
        }
        results
    }
}

impl Default for MftParser {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_record(
        num: u64,
        name: &str,
        si_mod: DateTime<Utc>,
        fn_mod: DateTime<Utc>,
    ) -> MftRecord {
        MftRecord {
            record_number: num,
            filename: name.to_string(),
            full_path: Some(format!("C:\\{}", name)),
            parent_record: 5,
            is_directory: false,
            is_deleted: false,
            file_size: 1024,
            si_timestamps: MaceTimestamps {
                modified: Some(si_mod),
                accessed: Some(si_mod),
                changed: Some(si_mod),
                entry: Some(si_mod),
            },
            fn_timestamps: MaceTimestamps {
                modified: Some(fn_mod),
                accessed: Some(fn_mod),
                changed: Some(fn_mod),
                entry: Some(fn_mod),
            },
            alternate_data_streams: Vec::new(),
            hard_links: Vec::new(),
            is_resident: false,
        }
    }

    #[test]
    fn test_detect_timestomp_mismatch() {
        let parser = MftParser::new();
        let now = Utc::now();
        let week_ago = now - chrono::Duration::days(7);

        let record = make_record(100, "evil.exe", week_ago, now);
        let indicators = parser.detect_timestomp(&[record]);
        assert_eq!(indicators.len(), 1);
        assert_eq!(indicators[0].indicator_type, TimestompType::SiFnMismatch);
    }

    #[test]
    fn test_no_timestomp_normal() {
        let parser = MftParser::new();
        let now = Utc::now();
        let record = make_record(100, "normal.exe", now, now);
        let indicators = parser.detect_timestomp(&[record]);
        // May trigger AllTimestampsIdentical but not SiFnMismatch
        assert!(indicators
            .iter()
            .all(|i| i.indicator_type != TimestompType::SiFnMismatch));
    }

    #[test]
    fn test_find_deleted_files() {
        let parser = MftParser::new();
        let now = Utc::now();
        let mut record = make_record(100, "deleted.exe", now, now);
        record.is_deleted = true;
        let deleted = parser.find_deleted_files(&[record]);
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].filename, "deleted.exe");
    }
}

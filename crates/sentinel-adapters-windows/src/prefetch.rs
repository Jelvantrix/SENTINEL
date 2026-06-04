//! Windows Prefetch file parser — execution history.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefetchRecord {
    pub executable_name: String,
    pub run_count: u32,
    pub last_run_times: Vec<DateTime<Utc>>,
    pub prefetch_hash: String,
    pub file_references: Vec<PathBuf>,
    pub volumes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspiciousPrefetch {
    pub record: PrefetchRecord,
    pub reason: String,
    pub confidence: f64,
}

pub fn detect_suspicious_prefetch(record: &PrefetchRecord) -> Option<SuspiciousPrefetch> {
    let suspicious_executables = [
        "mimikatz", "psexec", "procdump", "lazagne", "rubeus",
        "sharphound", "bloodhound", "cobalt", "meterpreter",
    ];
    let name_lower = record.executable_name.to_lowercase();
    for tool in &suspicious_executables {
        if name_lower.contains(tool) {
            return Some(SuspiciousPrefetch {
                record: record.clone(),
                reason: format!("Known offensive tool: {}", tool),
                confidence: 0.9,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suspicious_prefetch() {
        let record = PrefetchRecord {
            executable_name: "MIMIKATZ.EXE".to_string(),
            run_count: 3,
            last_run_times: Vec::new(),
            prefetch_hash: "12345678".to_string(),
            file_references: Vec::new(),
            volumes: Vec::new(),
        };
        assert!(detect_suspicious_prefetch(&record).is_some());
    }
}

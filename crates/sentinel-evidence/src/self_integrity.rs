//! Self-integrity monitoring — verifies SENTINEL's own files haven't been tampered with.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Integrity baseline for monitored files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityBaseline {
    /// File hash map: path → expected SHA-256.
    pub file_hashes: HashMap<PathBuf, String>,
    /// Baseline creation timestamp.
    pub created_at: String,
    /// Baseline version.
    pub version: u32,
}

/// Integrity check result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum IntegrityStatus {
    /// File matches baseline.
    Valid,
    /// File has been modified.
    Modified,
    /// File is missing.
    Missing,
    /// New file not in baseline.
    NewFile,
}

/// Result of an integrity check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityCheckResult {
    /// Path checked.
    pub path: PathBuf,
    /// Status.
    pub status: IntegrityStatus,
    /// Expected hash.
    pub expected_hash: Option<String>,
    /// Actual hash.
    pub actual_hash: Option<String>,
}

impl IntegrityBaseline {
    /// Create a new empty baseline.
    pub fn new() -> Self {
        Self {
            file_hashes: HashMap::new(),
            created_at: chrono::Utc::now().to_rfc3339(),
            version: 1,
        }
    }

    /// Add a file to the baseline by computing its hash.
    pub fn add_file(&mut self, path: &Path) -> Option<String> {
        let data = std::fs::read(path).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(&data);
        let hash = format!("{:x}", hasher.finalize());
        self.file_hashes.insert(path.to_path_buf(), hash.clone());
        Some(hash)
    }

    /// Verify all files against the baseline.
    pub fn verify(&self) -> Vec<IntegrityCheckResult> {
        let mut results = Vec::new();
        for (path, expected) in &self.file_hashes {
            if !path.exists() {
                results.push(IntegrityCheckResult {
                    path: path.clone(),
                    status: IntegrityStatus::Missing,
                    expected_hash: Some(expected.clone()),
                    actual_hash: None,
                });
                continue;
            }

            let actual = match std::fs::read(path) {
                Ok(data) => {
                    let mut hasher = Sha256::new();
                    hasher.update(&data);
                    format!("{:x}", hasher.finalize())
                }
                Err(_) => {
                    results.push(IntegrityCheckResult {
                        path: path.clone(),
                        status: IntegrityStatus::Missing,
                        expected_hash: Some(expected.clone()),
                        actual_hash: None,
                    });
                    continue;
                }
            };

            let status = if actual == *expected {
                IntegrityStatus::Valid
            } else {
                IntegrityStatus::Modified
            };

            results.push(IntegrityCheckResult {
                path: path.clone(),
                status,
                expected_hash: Some(expected.clone()),
                actual_hash: Some(actual),
            });
        }
        results
    }

    /// Count of monitored files.
    pub fn file_count(&self) -> usize {
        self.file_hashes.len()
    }
}

impl Default for IntegrityBaseline {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_baseline_add_and_verify() {
        let dir = std::env::temp_dir().join("sentinel_integrity_test");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("test.txt");
        std::fs::File::create(&file).unwrap().write_all(b"hello").unwrap();

        let mut baseline = IntegrityBaseline::new();
        baseline.add_file(&file);
        assert_eq!(baseline.file_count(), 1);

        let results = baseline.verify();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].status, IntegrityStatus::Valid);

        // Modify file
        std::fs::File::create(&file).unwrap().write_all(b"modified").unwrap();
        let results = baseline.verify();
        assert_eq!(results[0].status, IntegrityStatus::Modified);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

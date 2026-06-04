//! Parquet-based cold storage for event archival.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParquetPartition {
    pub path: PathBuf,
    pub date: String,
    pub event_count: u64,
    pub size_bytes: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivePolicy {
    pub hot_days: u32,
    pub warm_days: u32,
    pub cold_days: u32,
    pub compression: CompressionType,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CompressionType { Snappy, Zstd, Gzip, None }

impl Default for ArchivePolicy {
    fn default() -> Self {
        Self { hot_days: 7, warm_days: 30, cold_days: 365, compression: CompressionType::Zstd }
    }
}

pub struct ParquetStore {
    base_path: PathBuf,
    policy: ArchivePolicy,
    partitions: Vec<ParquetPartition>,
}

impl ParquetStore {
    pub fn new(base_path: PathBuf) -> Self {
        Self { base_path, policy: ArchivePolicy::default(), partitions: Vec::new() }
    }

    pub fn with_policy(mut self, policy: ArchivePolicy) -> Self { self.policy = policy; self }

    pub fn partition_count(&self) -> usize { self.partitions.len() }

    pub fn total_events(&self) -> u64 { self.partitions.iter().map(|p| p.event_count).sum() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_parquet_store() {
        let store = ParquetStore::new(PathBuf::from("/tmp/test"));
        assert_eq!(store.partition_count(), 0);
    }
}

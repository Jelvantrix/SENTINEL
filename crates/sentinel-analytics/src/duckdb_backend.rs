//! DuckDB analytical backend for security analytics.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuckDbConfig {
    pub db_path: PathBuf,
    pub memory_limit: String,
    pub threads: u32,
}

impl Default for DuckDbConfig {
    fn default() -> Self {
        Self { db_path: PathBuf::from(":memory:"), memory_limit: "2GB".to_string(), threads: 4 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub row_count: usize,
    pub execution_time_ms: u64,
}

/// DuckDB analytical query interface (trait-based for future implementation).
pub trait AnalyticsBackend: Send + Sync {
    fn query(&self, sql: &str) -> crate::Result<QueryResult>;
    fn ingest_batch(&self, events_json: &str) -> crate::Result<u64>;
}

/// In-memory analytics backend for testing and basic operations.
pub struct InMemoryAnalyticsBackend {
    data: Vec<serde_json::Value>,
}

impl InMemoryAnalyticsBackend {
    pub fn new() -> Self { Self { data: Vec::new() } }

    pub fn ingest(&mut self, event: serde_json::Value) {
        self.data.push(event);
    }

    pub fn count(&self) -> usize { self.data.len() }

    pub fn top_by_field(&self, field: &str, limit: usize) -> Vec<(String, usize)> {
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for item in &self.data {
            if let Some(val) = item.get(field).and_then(|v| v.as_str()) {
                *counts.entry(val.to_string()).or_insert(0) += 1;
            }
        }
        let mut sorted: Vec<(String, usize)> = counts.into_iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        sorted.into_iter().take(limit).collect()
    }
}

impl Default for InMemoryAnalyticsBackend {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_in_memory_backend() {
        let mut backend = InMemoryAnalyticsBackend::new();
        backend.ingest(serde_json::json!({"process": "bash", "action": "exec"}));
        backend.ingest(serde_json::json!({"process": "curl", "action": "exec"}));
        backend.ingest(serde_json::json!({"process": "bash", "action": "exec"}));
        assert_eq!(backend.count(), 3);
        let top = backend.top_by_field("process", 2);
        assert_eq!(top[0].0, "bash");
        assert_eq!(top[0].1, 2);
    }
}

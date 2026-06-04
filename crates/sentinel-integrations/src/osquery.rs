//! Osquery result ingestion.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsqueryResult {
    pub name: String,
    pub host_identifier: String,
    pub unix_time: i64,
    pub action: OsqueryAction,
    pub columns: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OsqueryAction { Added, Removed, Snapshot }

pub struct OsqueryIngester;

impl OsqueryIngester {
    pub fn new() -> Self { Self }

    pub fn parse_result_log(&self, json_str: &str) -> crate::Result<Vec<OsqueryResult>> {
        serde_json::from_str::<Vec<OsqueryResult>>(json_str)
            .map_err(|e| crate::IntegrationError::Parse(e.to_string()))
    }

    pub fn parse_single(&self, json_str: &str) -> crate::Result<OsqueryResult> {
        serde_json::from_str::<OsqueryResult>(json_str)
            .map_err(|e| crate::IntegrationError::Parse(e.to_string()))
    }
}

impl Default for OsqueryIngester {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_osquery_result() {
        let ingester = OsqueryIngester::new();
        let json = r#"[{"name":"processes","host_identifier":"host1","unix_time":1700000000,"action":"added","columns":{"pid":"1234","name":"bash"}}]"#;
        let results = ingester.parse_result_log(json).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "processes");
    }
}

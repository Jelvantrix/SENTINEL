//! Velociraptor artifact ingestion.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VelociraptorArtifact {
    pub artifact_name: String,
    pub client_id: String,
    pub flow_id: String,
    pub rows: Vec<HashMap<String, serde_json::Value>>,
}

pub struct VelociraptorIngester;

impl VelociraptorIngester {
    pub fn new() -> Self { Self }

    pub fn parse_artifact_json(&self, json_str: &str) -> crate::Result<VelociraptorArtifact> {
        serde_json::from_str(json_str).map_err(|e| crate::IntegrationError::Parse(e.to_string()))
    }
}

impl Default for VelociraptorIngester {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_velociraptor_parse() {
        let ingester = VelociraptorIngester::new();
        let json = r#"{"artifact_name":"Windows.System.Pslist","client_id":"C.123","flow_id":"F.456","rows":[{"Name":"svchost.exe","Pid":1234}]}"#;
        let artifact = ingester.parse_artifact_json(json).unwrap();
        assert_eq!(artifact.artifact_name, "Windows.System.Pslist");
    }
}

//! STIX/TAXII local intelligence exchange.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StixBundle {
    #[serde(rename = "type")]
    pub bundle_type: String,
    pub id: String,
    pub objects: Vec<serde_json::Value>,
}

pub struct StixTaxiiClient;

impl StixTaxiiClient {
    pub fn new() -> Self { Self }

    pub fn parse_bundle(&self, json_str: &str) -> crate::Result<StixBundle> {
        serde_json::from_str(json_str).map_err(|e| crate::IntegrationError::Parse(e.to_string()))
    }

    pub fn export_bundle(&self, indicators: &[serde_json::Value]) -> StixBundle {
        StixBundle {
            bundle_type: "bundle".to_string(),
            id: format!("bundle--{}", uuid::Uuid::new_v4()),
            objects: indicators.to_vec(),
        }
    }
}

impl Default for StixTaxiiClient {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stix_bundle() {
        let client = StixTaxiiClient::new();
        let bundle = client.export_bundle(&[serde_json::json!({"type": "indicator"})]);
        assert_eq!(bundle.objects.len(), 1);
    }
}

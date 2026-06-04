//! Suricata EVE JSON ingestion.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuricataAlert {
    pub timestamp: String,
    pub event_type: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dest_ip: String,
    pub dest_port: u16,
    pub proto: String,
    pub alert: Option<SuricataAlertDetails>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuricataAlertDetails {
    pub action: String,
    pub signature_id: u64,
    pub signature: String,
    pub category: String,
    pub severity: u8,
}

pub struct SuricataIngester;

impl SuricataIngester {
    pub fn new() -> Self { Self }

    pub fn parse_eve_line(&self, json_str: &str) -> crate::Result<SuricataAlert> {
        serde_json::from_str(json_str).map_err(|e| crate::IntegrationError::Parse(e.to_string()))
    }
}

impl Default for SuricataIngester {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suricata_parse() {
        let ingester = SuricataIngester::new();
        let json = r#"{"timestamp":"2024-01-01","event_type":"alert","src_ip":"10.0.0.1","src_port":12345,"dest_ip":"10.0.0.2","dest_port":80,"proto":"TCP","alert":{"action":"allowed","signature_id":2001,"signature":"ET MALWARE","category":"Malware","severity":1}}"#;
        let alert = ingester.parse_eve_line(json).unwrap();
        assert!(alert.alert.is_some());
    }
}

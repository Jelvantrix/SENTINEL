//! OpenTelemetry Protocol (OTLP) ingestion — receive traces, metrics, logs.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtlpSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub operation_name: String,
    pub service_name: String,
    pub start_time_ns: u64,
    pub duration_ns: u64,
    pub status: OtlpStatus,
    pub attributes: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OtlpStatus { Ok, Error, Unset }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtlpLogRecord {
    pub timestamp_ns: u64,
    pub severity_number: u8,
    pub severity_text: String,
    pub body: String,
    pub resource: Vec<(String, String)>,
    pub attributes: Vec<(String, String)>,
}

pub struct OtlpIngester;

impl OtlpIngester {
    pub fn new() -> Self { Self }

    pub fn parse_span_json(&self, json_str: &str) -> crate::Result<OtlpSpan> {
        serde_json::from_str(json_str).map_err(|e| crate::IntegrationError::Parse(e.to_string()))
    }
}

impl Default for OtlpIngester {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_otlp_span_parse() {
        let ingester = OtlpIngester::new();
        let json = r#"{"trace_id":"abc","span_id":"def","parent_span_id":null,"operation_name":"GET /api","service_name":"web","start_time_ns":1000000,"duration_ns":5000,"status":"ok","attributes":[]}"#;
        let span = ingester.parse_span_json(json).unwrap();
        assert_eq!(span.operation_name, "GET /api");
    }
}

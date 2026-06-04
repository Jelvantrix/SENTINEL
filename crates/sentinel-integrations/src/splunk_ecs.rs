//! Splunk HEC / Elastic Common Schema (ECS) export.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplunkHecEvent {
    pub time: f64,
    pub host: String,
    pub source: String,
    pub sourcetype: String,
    pub event: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcsEvent {
    #[serde(rename = "@timestamp")]
    pub timestamp: String,
    pub event: EcsEventDetails,
    pub host: EcsHost,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcsEventDetails {
    pub kind: String,
    pub category: Vec<String>,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcsHost {
    pub hostname: String,
}

pub struct SplunkEcsExporter;

impl SplunkEcsExporter {
    pub fn new() -> Self { Self }

    pub fn to_splunk_hec(&self, event: &serde_json::Value, host: &str) -> SplunkHecEvent {
        SplunkHecEvent {
            time: chrono::Utc::now().timestamp() as f64,
            host: host.to_string(),
            source: "sentinel".to_string(),
            sourcetype: "sentinel:event".to_string(),
            event: event.clone(),
        }
    }

    pub fn to_ecs(&self, event: &serde_json::Value, host: &str) -> EcsEvent {
        EcsEvent {
            timestamp: chrono::Utc::now().to_rfc3339(),
            event: EcsEventDetails {
                kind: "event".to_string(),
                category: vec!["process".to_string()],
                action: event.get("event_type").and_then(|e| e.as_str()).unwrap_or("unknown").to_string(),
            },
            host: EcsHost { hostname: host.to_string() },
        }
    }
}

impl Default for SplunkEcsExporter {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_splunk_export() {
        let exporter = SplunkEcsExporter::new();
        let event = serde_json::json!({"event_type": "process.start"});
        let hec = exporter.to_splunk_hec(&event, "host1");
        assert_eq!(hec.source, "sentinel");
    }

    #[test]
    fn test_ecs_export() {
        let exporter = SplunkEcsExporter::new();
        let event = serde_json::json!({"event_type": "process.start"});
        let ecs = exporter.to_ecs(&event, "host1");
        assert_eq!(ecs.event.action, "process.start");
    }
}

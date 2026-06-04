use crate::ingestor::RawEvent;
use crate::{IngestionError, Result};
use sentinel_events::SourceType;
use serde_json::{json, Value};
use std::path::Path;
use tracing::{info, warn};

/// Windows EVTX log importer — parses EVTX XML format into raw events.
/// Since we don't include the evtx crate (large dependency), this handles
/// pre-exported EVTX-to-JSON format which is the standard offline analysis path.
pub struct EvtxImporter;

impl EvtxImporter {
    pub fn new() -> Self {
        Self
    }

    /// Import an EVTX file that has been pre-converted to JSON Lines format.
    /// This is the standard workflow: `evtx_dump -o jsonl file.evtx > events.jsonl`
    pub async fn import_jsonl(&self, path: &Path) -> Result<Vec<RawEvent>> {
        let content = tokio::fs::read_to_string(path)
            .await
            .map_err(IngestionError::Io)?;

        let mut events = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            match serde_json::from_str::<Value>(line) {
                Ok(data) => {
                    let event = self.normalize_evtx_json(data, path);
                    events.push(event);
                }
                Err(e) => {
                    warn!("Skipping EVTX line {}: {}", idx, e);
                }
            }
        }

        info!("Imported {} EVTX events from {:?}", events.len(), path);
        Ok(events)
    }

    /// Import EVTX data from a JSON array string
    pub fn import_json_array(&self, data: &str) -> Result<Vec<RawEvent>> {
        let array: Vec<Value> =
            serde_json::from_str(data).map_err(|e| IngestionError::Parse(e.to_string()))?;

        let events: Vec<RawEvent> = array
            .into_iter()
            .map(|v| self.normalize_evtx_json(v, Path::new("<memory>")))
            .collect();

        info!("Imported {} EVTX events from JSON array", events.len());
        Ok(events)
    }

    fn normalize_evtx_json(&self, mut data: Value, path: &Path) -> RawEvent {
        // Extract common EVTX fields and normalize them
        if let Some(system) = data.get("System").cloned() {
            let event_id = system
                .get("EventID")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let channel = system
                .get("Channel")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown")
                .to_string();
            let computer = system
                .get("Computer")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown")
                .to_string();
            let timestamp = system
                .get("TimeCreated")
                .and_then(|v| v.get("#attributes"))
                .and_then(|v| v.get("SystemTime"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            // Enrich the data with normalized fields
            if let Some(obj) = data.as_object_mut() {
                obj.insert("_evtx_event_id".to_string(), json!(event_id));
                obj.insert("_evtx_channel".to_string(), json!(channel));
                obj.insert("_evtx_computer".to_string(), json!(computer));
                obj.insert("_evtx_timestamp".to_string(), json!(timestamp));
            }
        }

        RawEvent {
            source_type: SourceType::WindowsEvtx,
            data,
            source_path: Some(path.to_string_lossy().to_string()),
        }
    }

    /// Map EVTX Event IDs to SENTINEL event types
    pub fn event_id_to_type(event_id: u64) -> &'static str {
        match event_id {
            // Process events
            1 => "process.start",     // Sysmon Process Creation
            5 => "process.stop",      // Sysmon Process Terminated
            8 => "process.inject",    // Sysmon CreateRemoteThread
            // File events
            11 => "file.create",      // Sysmon File Created
            23 => "file.delete",      // Sysmon File Delete
            // Network events
            3 => "network.connect",   // Sysmon Network Connection
            22 => "network.dns",      // Sysmon DNS Query
            // Identity events
            4624 => "identity.login",  // Successful Logon
            4625 => "identity.login",  // Failed Logon
            4634 => "identity.logout", // Logoff
            4672 => "identity.privilege_change", // Special Privileges
            4688 => "process.start",   // Process Creation
            4689 => "process.stop",    // Process Exit
            // Registry events
            12 => "config.change",     // Sysmon Registry Object Added/Deleted
            13 => "config.change",     // Sysmon Registry Value Set
            // Service events
            7045 => "config.change",   // New Service Installed
            _ => "system.unknown",
        }
    }
}

impl Default for EvtxImporter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evtx_json_import() {
        let json_data = r##"[
            {
                "System": {
                    "EventID": 4624,
                    "Channel": "Security",
                    "Computer": "DC01",
                    "TimeCreated": {
                        "#attributes": {
                            "SystemTime": "2024-01-15T10:30:00.000Z"
                        }
                    }
                },
                "EventData": {
                    "TargetUserName": "admin",
                    "LogonType": "10"
                }
            }
        ]"##;

        let importer = EvtxImporter::new();
        let events = importer.import_json_array(json_data).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["_evtx_event_id"], 4624);
        assert_eq!(events[0].data["_evtx_computer"], "DC01");
    }

    #[test]
    fn test_event_id_mapping() {
        assert_eq!(EvtxImporter::event_id_to_type(4624), "identity.login");
        assert_eq!(EvtxImporter::event_id_to_type(1), "process.start");
        assert_eq!(EvtxImporter::event_id_to_type(3), "network.connect");
    }
}

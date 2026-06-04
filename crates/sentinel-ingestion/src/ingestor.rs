use crate::{IngestionError, Result};
use sentinel_events::SourceType;
use std::path::Path;
use tokio::sync::mpsc;
use tracing::{info, warn};

/// The ingestion layer — reads raw events from files, streams, or live sensors
/// and forwards them for normalization and processing.
pub struct Ingestor {
    sender: mpsc::Sender<RawEvent>,
    events_ingested: u64,
}

/// A raw event before normalization
#[derive(Debug, Clone)]
pub struct RawEvent {
    pub source_type: SourceType,
    pub data: serde_json::Value,
    pub source_path: Option<String>,
}

impl Ingestor {
    pub fn new(sender: mpsc::Sender<RawEvent>) -> Self {
        Self {
            sender,
            events_ingested: 0,
        }
    }

    /// Ingest a JSON Lines file
    pub async fn ingest_jsonl_file(&mut self, path: &Path, source_type: SourceType) -> Result<u64> {
        let content = tokio::fs::read_to_string(path)
            .await
            .map_err(IngestionError::Io)?;

        let mut count = 0u64;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            match serde_json::from_str(line) {
                Ok(data) => {
                    let raw_event = RawEvent {
                        source_type: source_type.clone(),
                        data,
                        source_path: Some(path.to_string_lossy().to_string()),
                    };

                    self.sender
                        .send(raw_event)
                        .await
                        .map_err(|e| IngestionError::Channel(e.to_string()))?;

                    count += 1;
                    self.events_ingested += 1;
                }
                Err(e) => {
                    warn!("Skipping unparseable line: {}", e);
                }
            }
        }

        info!("Ingested {} events from {:?}", count, path);
        Ok(count)
    }

    /// Ingest a single raw JSON event
    pub async fn ingest_raw(
        &mut self,
        data: serde_json::Value,
        source_type: SourceType,
    ) -> Result<()> {
        let raw_event = RawEvent {
            source_type,
            data,
            source_path: None,
        };

        self.sender
            .send(raw_event)
            .await
            .map_err(|e| IngestionError::Channel(e.to_string()))?;

        self.events_ingested += 1;
        Ok(())
    }

    pub fn events_ingested(&self) -> u64 {
        self.events_ingested
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn test_ingest_raw_event() {
        let (sender, mut receiver) = mpsc::channel(100);
        let mut ingestor = Ingestor::new(sender);

        let data = json!({"hostname": "test", "message": "test event"});
        ingestor.ingest_raw(data, SourceType::Syslog).await.unwrap();

        assert_eq!(ingestor.events_ingested(), 1);

        let received = receiver.recv().await.unwrap();
        assert_eq!(received.data["hostname"], "test");
    }
}

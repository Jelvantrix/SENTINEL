use crate::bus::{EventBus, EventMessage, EventProcessor, Priority};
use crate::config::SentinelConfig;
use crate::error::{Result, SentinelError};
use sentinel_events::NormalizedEvent;
use tokio::sync::mpsc;

/// The Live System Intelligence Engine (Module A1).
/// Core event processing loop that maintains the unified environment model.
pub struct SentinelEngine {
    _config: SentinelConfig,
    bus: EventBus,
    _processor: EventProcessor,
    event_count: u64,
}

impl SentinelEngine {
    pub fn new(config: SentinelConfig) -> (Self, mpsc::Receiver<EventMessage>) {
        let (bus, receiver) = EventBus::new(config.event_bus.channel_capacity);
        let processor = EventProcessor::new();

        let engine = Self {
            _config: config,
            bus,
            _processor: processor,
            event_count: 0,
        };

        (engine, receiver)
    }

    /// Ingest a normalized event into the engine's processing pipeline
    pub async fn ingest(&mut self, event: NormalizedEvent) -> Result<()> {
        let topic = EventProcessor::classify(&event);

        let message = EventMessage {
            topic,
            event,
            priority: Priority::Normal,
        };

        self.bus
            .publish(message)
            .await
            .map_err(|e| SentinelError::EventBus(e.to_string()))?;

        self.event_count += 1;
        Ok(())
    }

    /// Get the total number of events processed
    pub fn event_count(&self) -> u64 {
        self.event_count
    }

    /// Get a broadcast subscriber for fan-out processing
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<EventMessage> {
        self.bus.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinel_events::*;

    #[tokio::test]
    async fn test_engine_ingest() {
        let config = SentinelConfig::default();
        let (mut engine, mut receiver) = SentinelEngine::new(config);

        let event = NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            HostInfo {
                hostname: "test".to_string(),
                ip: None,
                asset_id: None,
                os: OsType::Linux,
            },
            ActorInfo::default(),
            SourceInfo {
                source_type: SourceType::LinuxAudit,
                name: "test".to_string(),
                raw_event_id: None,
                parser_version: "1.0.0".to_string(),
                collection_host: "test".to_string(),
            },
        );

        engine.ingest(event).await.unwrap();
        assert_eq!(engine.event_count(), 1);

        let msg = receiver.recv().await.unwrap();
        assert_eq!(msg.priority, Priority::Normal);
    }
}

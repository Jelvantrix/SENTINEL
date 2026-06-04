use sentinel_events::NormalizedEvent;
use tokio::sync::{broadcast, mpsc};

/// Topic-based routing for the Security Nervous System (Module A3).
/// Implements publish-subscribe with typed topics for event routing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Topic {
    AssetStateChanged,
    IdentityBehaviorChanged,
    ProcessSuspicious,
    NetworkAnomaly,
    PolicyViolated,
    TrustDegraded,
    FileModified,
    AlertGenerated,
    AllEvents,
}

/// Message envelope wrapping events with routing metadata
#[derive(Debug, Clone)]
pub struct EventMessage {
    pub topic: Topic,
    pub event: NormalizedEvent,
    pub priority: Priority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Low,
    Normal,
    High,
    Critical,
}

/// The core event bus — Tokio MPSC channels with topic-based fan-out.
/// Processes all normalized events and routes them to subscribers.
pub struct EventBus {
    sender: mpsc::Sender<EventMessage>,
    broadcast: broadcast::Sender<EventMessage>,
    capacity: usize,
}

impl EventBus {
    pub fn new(capacity: usize) -> (Self, mpsc::Receiver<EventMessage>) {
        let (sender, receiver) = mpsc::channel(capacity);
        let (broadcast, _) = broadcast::channel(capacity);

        let bus = Self {
            sender,
            broadcast,
            capacity,
        };

        (bus, receiver)
    }

    /// Publish an event to the bus. Non-blocking with backpressure.
    pub async fn publish(&self, message: EventMessage) -> Result<(), BusError> {
        self.sender
            .send(message.clone())
            .await
            .map_err(|_| BusError::ChannelClosed)?;

        // Best-effort broadcast to subscribers; lag is tolerable
        let _ = self.broadcast.send(message);
        Ok(())
    }

    /// Subscribe to receive broadcast events (for fan-out to multiple consumers)
    pub fn subscribe(&self) -> broadcast::Receiver<EventMessage> {
        self.broadcast.subscribe()
    }

    /// Get current capacity
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

/// Event processor that consumes from the bus and routes to handlers
pub struct EventProcessor {
    registered_topics: Vec<Topic>,
}

impl EventProcessor {
    pub fn new() -> Self {
        Self {
            registered_topics: Vec::new(),
        }
    }

    /// Register interest in a topic
    pub fn register_topic(&mut self, topic: Topic) {
        if !self.registered_topics.contains(&topic) {
            self.registered_topics.push(topic);
        }
    }

    /// Route a single event message to matching topic handlers
    pub fn route<'a>(&self, message: &'a EventMessage) -> Vec<&'a Topic> {
        let mut matched = Vec::new();
        if self.registered_topics.contains(&message.topic) {
            matched.push(&message.topic);
        }
        if self.registered_topics.contains(&Topic::AllEvents) {
            matched.push(&Topic::AllEvents);
        }
        matched
    }

    /// Classify an event to determine its topic
    pub fn classify(event: &NormalizedEvent) -> Topic {
        use sentinel_events::EventClass;
        match &event.event_class {
            EventClass::Process => Topic::ProcessSuspicious,
            EventClass::Network => Topic::NetworkAnomaly,
            EventClass::File => Topic::FileModified,
            EventClass::Identity => Topic::IdentityBehaviorChanged,
            EventClass::Config => Topic::AssetStateChanged,
            EventClass::Alert => Topic::AlertGenerated,
            EventClass::System => Topic::AssetStateChanged,
        }
    }
}

impl Default for EventProcessor {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BusError {
    #[error("Event bus channel closed")]
    ChannelClosed,
    #[error("Handler error: {0}")]
    Handler(String),
    #[error("Backpressure: channel full")]
    Backpressure,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinel_events::*;

    fn make_test_event() -> NormalizedEvent {
        NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            HostInfo {
                hostname: "test-host".to_string(),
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
        )
    }

    #[tokio::test]
    async fn test_event_bus_publish_receive() {
        let (bus, mut receiver) = EventBus::new(100);

        let event = make_test_event();
        let message = EventMessage {
            topic: Topic::ProcessSuspicious,
            event,
            priority: Priority::Normal,
        };

        bus.publish(message).await.unwrap();

        let received = receiver.recv().await.unwrap();
        assert_eq!(received.topic, Topic::ProcessSuspicious);
        assert_eq!(received.priority, Priority::Normal);
    }

    #[tokio::test]
    async fn test_event_bus_broadcast() {
        let (bus, _receiver) = EventBus::new(100);
        let mut sub1 = bus.subscribe();
        let mut sub2 = bus.subscribe();

        let event = make_test_event();
        let message = EventMessage {
            topic: Topic::AllEvents,
            event,
            priority: Priority::High,
        };

        bus.publish(message).await.unwrap();

        let r1 = sub1.recv().await.unwrap();
        let r2 = sub2.recv().await.unwrap();
        assert_eq!(r1.topic, Topic::AllEvents);
        assert_eq!(r2.topic, Topic::AllEvents);
    }

    #[test]
    fn test_event_classification() {
        let event = make_test_event();
        let topic = EventProcessor::classify(&event);
        assert_eq!(topic, Topic::ProcessSuspicious);
    }

    #[test]
    fn test_processor_routing() {
        let processor = EventProcessor::new();
        let event = make_test_event();
        let message = EventMessage {
            topic: Topic::ProcessSuspicious,
            event,
            priority: Priority::Normal,
        };
        let matched = processor.route(&message);
        // No handlers registered, so no matches
        assert!(matched.is_empty());
    }
}

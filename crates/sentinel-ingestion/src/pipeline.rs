use crate::ingestor::RawEvent;
use crate::{IngestionError, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::info;

/// The ingestion pipeline — orchestrates multiple ingestion sources with
/// backpressure, rate limiting, and metrics.
pub struct IngestionPipeline {
    sender: mpsc::Sender<RawEvent>,
    events_total: Arc<AtomicU64>,
    events_dropped: Arc<AtomicU64>,
    max_batch_size: usize,
    #[allow(dead_code)]
    backpressure_threshold: usize,
}

/// Pipeline metrics
#[derive(Debug, Clone)]
pub struct PipelineMetrics {
    pub events_total: u64,
    pub events_dropped: u64,
    pub queue_utilization: f64,
}

impl IngestionPipeline {
    pub fn new(sender: mpsc::Sender<RawEvent>, queue_capacity: usize) -> Self {
        Self {
            sender,
            events_total: Arc::new(AtomicU64::new(0)),
            events_dropped: Arc::new(AtomicU64::new(0)),
            max_batch_size: 10000,
            backpressure_threshold: queue_capacity * 8 / 10,
        }
    }

    pub fn with_max_batch_size(mut self, size: usize) -> Self {
        self.max_batch_size = size;
        self
    }

    /// Submit a batch of raw events with backpressure handling
    pub async fn submit_batch(
        &self,
        events: Vec<RawEvent>,
    ) -> Result<u64> {
        let mut submitted = 0u64;

        for event in events {
            match self.sender.try_send(event) {
                Ok(()) => {
                    submitted += 1;
                    self.events_total.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Full(event)) => {
                    // Backpressure: wait and retry
                    self.sender
                        .send(event)
                        .await
                        .map_err(|e| IngestionError::Channel(e.to_string()))?;
                    submitted += 1;
                    self.events_total.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.events_dropped.fetch_add(1, Ordering::Relaxed);
                    return Err(IngestionError::Channel("Pipeline closed".to_string()));
                }
            }
        }

        info!("Submitted {} events to pipeline", submitted);
        Ok(submitted)
    }

    /// Submit a single event
    pub async fn submit(&self, event: RawEvent) -> Result<()> {
        self.sender
            .send(event)
            .await
            .map_err(|e| IngestionError::Channel(e.to_string()))?;
        self.events_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Get current pipeline metrics
    pub fn metrics(&self) -> PipelineMetrics {
        PipelineMetrics {
            events_total: self.events_total.load(Ordering::Relaxed),
            events_dropped: self.events_dropped.load(Ordering::Relaxed),
            queue_utilization: 0.0, // Would need receiver stats
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_events::SourceType;
    use serde_json::json;

    #[tokio::test]
    async fn test_pipeline_submit() {
        let (sender, mut receiver) = mpsc::channel(100);
        let pipeline = IngestionPipeline::new(sender, 100);

        let events = vec![
            RawEvent {
                source_type: SourceType::Syslog,
                data: json!({"message": "test1"}),
                source_path: None,
            },
            RawEvent {
                source_type: SourceType::Syslog,
                data: json!({"message": "test2"}),
                source_path: None,
            },
        ];

        let count = pipeline.submit_batch(events).await.unwrap();
        assert_eq!(count, 2);
        assert_eq!(pipeline.metrics().events_total, 2);

        let e1 = receiver.recv().await.unwrap();
        assert_eq!(e1.data["message"], "test1");
    }
}

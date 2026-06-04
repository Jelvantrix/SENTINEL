use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Beaconing detector — identifies periodic callback patterns typical
/// of C2 (command and control) communication.
pub struct BeaconingDetector {
    min_connections: usize,
    jitter_tolerance: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub timestamp: DateTime<Utc>,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconingResult {
    pub detection_id: Uuid,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub connection_count: usize,
    pub mean_interval_seconds: f64,
    pub std_dev_seconds: f64,
    pub jitter_ratio: f64,
    pub confidence: f64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub total_bytes: u64,
}

impl BeaconingDetector {
    pub fn new() -> Self {
        Self {
            min_connections: 5,
            jitter_tolerance: 0.3,
        }
    }

    pub fn with_min_connections(mut self, count: usize) -> Self {
        self.min_connections = count;
        self
    }

    pub fn with_jitter_tolerance(mut self, tolerance: f64) -> Self {
        self.jitter_tolerance = tolerance;
        self
    }

    /// Detect beaconing patterns in a set of connections
    pub fn detect(&self, connections: &[ConnectionRecord]) -> Vec<BeaconingResult> {
        let mut results = Vec::new();

        // Group by (src, dst, port)
        let mut groups: std::collections::HashMap<(&str, &str, u16), Vec<&ConnectionRecord>> =
            std::collections::HashMap::new();

        for conn in connections {
            groups
                .entry((&conn.src_ip, &conn.dst_ip, conn.dst_port))
                .or_default()
                .push(conn);
        }

        for ((src, dst, port), conns) in &groups {
            if conns.len() < self.min_connections {
                continue;
            }

            let mut sorted: Vec<&ConnectionRecord> = conns.clone();
            sorted.sort_by_key(|c| c.timestamp);

            // Compute intervals
            let intervals: Vec<f64> = sorted
                .windows(2)
                .map(|w| (w[1].timestamp - w[0].timestamp).num_seconds() as f64)
                .collect();

            if intervals.is_empty() {
                continue;
            }

            let mean_interval = intervals.iter().sum::<f64>() / intervals.len() as f64;

            if mean_interval <= 0.0 {
                continue;
            }

            let variance: f64 = intervals
                .iter()
                .map(|i| (i - mean_interval).powi(2))
                .sum::<f64>()
                / intervals.len() as f64;
            let std_dev = variance.sqrt();

            let jitter_ratio = std_dev / mean_interval;

            // Low jitter = likely beaconing
            if jitter_ratio <= self.jitter_tolerance {
                let confidence = (1.0 - jitter_ratio).max(0.0).min(1.0)
                    * (conns.len() as f64 / 20.0).min(1.0);

                let total_bytes: u64 = conns.iter().map(|c| c.bytes_sent + c.bytes_received).sum();

                results.push(BeaconingResult {
                    detection_id: Uuid::new_v4(),
                    src_ip: src.to_string(),
                    dst_ip: dst.to_string(),
                    dst_port: *port,
                    connection_count: conns.len(),
                    mean_interval_seconds: mean_interval,
                    std_dev_seconds: std_dev,
                    jitter_ratio,
                    confidence,
                    first_seen: sorted.first().unwrap().timestamp,
                    last_seen: sorted.last().unwrap().timestamp,
                    total_bytes,
                });
            }
        }

        // Sort by confidence descending
        results.sort_by(|a, b| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        results
    }
}

impl Default for BeaconingDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn test_beaconing_detection() {
        let detector = BeaconingDetector::new().with_min_connections(3);
        let now = Utc::now();

        // Create periodic connections every 60 seconds (with slight jitter)
        let connections: Vec<ConnectionRecord> = (0..20)
            .map(|i| ConnectionRecord {
                timestamp: now + Duration::seconds(i * 60 + (i % 3)),
                src_ip: "192.168.1.10".to_string(),
                dst_ip: "10.0.0.1".to_string(),
                dst_port: 443,
                bytes_sent: 256,
                bytes_received: 512,
            })
            .collect();

        let results = detector.detect(&connections);
        assert!(!results.is_empty());
        assert!(results[0].confidence > 0.5);
    }

    #[test]
    fn test_no_beaconing_random() {
        let detector = BeaconingDetector::new().with_jitter_tolerance(0.1);
        let now = Utc::now();

        // Create random connections (high jitter)
        let intervals = vec![10, 120, 5, 300, 60, 1, 500, 30, 200, 15];
        let mut cumulative = 0i64;
        let connections: Vec<ConnectionRecord> = intervals
            .into_iter()
            .map(|interval| {
                cumulative += interval;
                ConnectionRecord {
                    timestamp: now + Duration::seconds(cumulative),
                    src_ip: "192.168.1.10".to_string(),
                    dst_ip: "10.0.0.2".to_string(),
                    dst_port: 80,
                    bytes_sent: 128,
                    bytes_received: 256,
                }
            })
            .collect();

        let results = detector.detect(&connections);
        assert!(results.is_empty());
    }
}

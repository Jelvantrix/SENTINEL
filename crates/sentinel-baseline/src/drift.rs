use crate::trust::TrustRecord;
use chrono::{DateTime, Utc, Duration};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Drift detector — monitors trust score changes over time and generates
/// alerts when gradual degradation is detected (boiling frog detection).
pub struct DriftDetector {
    window_days: i64,
    drift_threshold: f64,
    #[allow(dead_code)]
    alert_cooldown_hours: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftAlert {
    pub alert_id: Uuid,
    pub entity_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub drift_type: DriftType,
    pub from_score: f64,
    pub to_score: f64,
    pub window_days: i64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DriftType {
    GradualDegradation,
    SuddenDrop,
    SustainedLow,
    Recovery,
}

impl DriftDetector {
    pub fn new() -> Self {
        Self {
            window_days: 7,
            drift_threshold: 15.0,
            alert_cooldown_hours: 24,
        }
    }

    pub fn with_window(mut self, days: i64) -> Self {
        self.window_days = days;
        self
    }

    pub fn with_threshold(mut self, threshold: f64) -> Self {
        self.drift_threshold = threshold;
        self
    }

    /// Check a trust record for drift patterns
    pub fn check_drift(&self, record: &TrustRecord) -> Vec<DriftAlert> {
        let mut alerts = Vec::new();
        let now = Utc::now();
        let window_start = now - Duration::days(self.window_days);

        let recent_deltas: Vec<_> = record
            .history
            .iter()
            .filter(|d| d.timestamp >= window_start)
            .collect();

        if recent_deltas.is_empty() {
            return alerts;
        }

        // Check for gradual degradation
        let total_change: f64 = recent_deltas
            .iter()
            .map(|d| d.to_score - d.from_score)
            .sum();

        if total_change <= -self.drift_threshold {
            let first_score = recent_deltas.first().map(|d| d.from_score).unwrap_or(100.0);
            let last_score = recent_deltas.last().map(|d| d.to_score).unwrap_or(100.0);

            alerts.push(DriftAlert {
                alert_id: Uuid::new_v4(),
                entity_id: record.entity_id,
                timestamp: now,
                drift_type: DriftType::GradualDegradation,
                from_score: first_score,
                to_score: last_score,
                window_days: self.window_days,
                description: format!(
                    "Trust degraded by {:.1} points over {} days (from {:.0} to {:.0})",
                    total_change.abs(),
                    self.window_days,
                    first_score,
                    last_score
                ),
            });
        }

        // Check for sudden drops
        for delta in &recent_deltas {
            let drop = delta.from_score - delta.to_score;
            if drop >= 20.0 {
                alerts.push(DriftAlert {
                    alert_id: Uuid::new_v4(),
                    entity_id: record.entity_id,
                    timestamp: delta.timestamp,
                    drift_type: DriftType::SuddenDrop,
                    from_score: delta.from_score,
                    to_score: delta.to_score,
                    window_days: self.window_days,
                    description: format!(
                        "Sudden trust drop of {:.1} points: {:.0} → {:.0} ({})",
                        drop, delta.from_score, delta.to_score, delta.reason
                    ),
                });
            }
        }

        // Check for sustained low trust
        if record.current_score < 40.0 {
            let low_duration = recent_deltas
                .iter()
                .filter(|d| d.to_score < 40.0)
                .count();
            if low_duration >= 3 {
                alerts.push(DriftAlert {
                    alert_id: Uuid::new_v4(),
                    entity_id: record.entity_id,
                    timestamp: now,
                    drift_type: DriftType::SustainedLow,
                    from_score: record.current_score,
                    to_score: record.current_score,
                    window_days: self.window_days,
                    description: format!(
                        "Trust sustained below 40 for {} observations — current: {:.0}",
                        low_duration, record.current_score
                    ),
                });
            }
        }

        alerts
    }
}

impl Default for DriftDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{TrustEngine, TrustEntityType};

    #[test]
    fn test_gradual_drift() {
        let engine = TrustEngine::new();
        let mut record = engine.create_record(Uuid::new_v4(), TrustEntityType::Asset);

        for i in 0..5 {
            engine.apply_penalty(
                &mut record,
                5.0,
                &format!("Anomaly {}", i),
                None,
            );
        }

        let detector = DriftDetector::new().with_threshold(15.0);
        let alerts = detector.check_drift(&record);
        assert!(alerts.iter().any(|a| a.drift_type == DriftType::GradualDegradation));
    }

    #[test]
    fn test_sudden_drop() {
        let engine = TrustEngine::new();
        let mut record = engine.create_record(Uuid::new_v4(), TrustEntityType::Asset);

        engine.apply_penalty(&mut record, 25.0, "Critical anomaly", None);

        let detector = DriftDetector::new();
        let alerts = detector.check_drift(&record);
        assert!(alerts.iter().any(|a| a.drift_type == DriftType::SuddenDrop));
    }
}

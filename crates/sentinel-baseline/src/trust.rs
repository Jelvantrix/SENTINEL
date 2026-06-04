use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Trust score engine — computes and maintains per-asset and per-identity
/// trust scores based on observed behavior and anomaly findings.
pub struct TrustEngine {
    #[allow(dead_code)]
    decay_rate_per_day: f64,
    #[allow(dead_code)]
    recovery_rate_per_day: f64,
}

/// Trust score record for an entity
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRecord {
    pub entity_id: Uuid,
    pub entity_type: TrustEntityType,
    pub current_score: f64,
    pub previous_score: f64,
    pub history: Vec<TrustDelta>,
    pub last_updated: DateTime<Utc>,
    pub factors: Vec<TrustFactor>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TrustEntityType {
    Asset,
    Identity,
}

/// A single trust score change event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustDelta {
    pub timestamp: DateTime<Utc>,
    pub from_score: f64,
    pub to_score: f64,
    pub reason: String,
    pub source_event: Option<Uuid>,
}

/// Factors contributing to the current trust score
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustFactor {
    pub name: String,
    pub weight: f64,
    pub value: f64,
    pub description: String,
}

impl TrustEngine {
    pub fn new() -> Self {
        Self {
            decay_rate_per_day: 1.0,
            recovery_rate_per_day: 2.0,
        }
    }

    /// Create a new trust record with initial full trust
    pub fn create_record(&self, entity_id: Uuid, entity_type: TrustEntityType) -> TrustRecord {
        TrustRecord {
            entity_id,
            entity_type,
            current_score: 100.0,
            previous_score: 100.0,
            history: Vec::new(),
            last_updated: Utc::now(),
            factors: vec![
                TrustFactor {
                    name: "baseline_conformance".to_string(),
                    weight: 0.3,
                    value: 1.0,
                    description: "Behavior matches established baseline".to_string(),
                },
                TrustFactor {
                    name: "anomaly_frequency".to_string(),
                    weight: 0.25,
                    value: 1.0,
                    description: "Rate of anomaly findings".to_string(),
                },
                TrustFactor {
                    name: "privilege_behavior".to_string(),
                    weight: 0.2,
                    value: 1.0,
                    description: "Privilege usage patterns".to_string(),
                },
                TrustFactor {
                    name: "network_behavior".to_string(),
                    weight: 0.15,
                    value: 1.0,
                    description: "Network communication patterns".to_string(),
                },
                TrustFactor {
                    name: "manual_adjustment".to_string(),
                    weight: 0.1,
                    value: 1.0,
                    description: "Analyst manual trust adjustments".to_string(),
                },
            ],
        }
    }

    /// Apply a trust penalty based on an anomaly finding
    pub fn apply_penalty(
        &self,
        record: &mut TrustRecord,
        penalty: f64,
        reason: &str,
        source_event: Option<Uuid>,
    ) {
        let old_score = record.current_score;
        record.current_score = (record.current_score - penalty).max(0.0);

        record.history.push(TrustDelta {
            timestamp: Utc::now(),
            from_score: old_score,
            to_score: record.current_score,
            reason: reason.to_string(),
            source_event,
        });

        record.previous_score = old_score;
        record.last_updated = Utc::now();
    }

    /// Apply trust recovery (positive observation)
    pub fn apply_recovery(
        &self,
        record: &mut TrustRecord,
        recovery: f64,
        reason: &str,
    ) {
        let old_score = record.current_score;
        record.current_score = (record.current_score + recovery).min(100.0);

        record.history.push(TrustDelta {
            timestamp: Utc::now(),
            from_score: old_score,
            to_score: record.current_score,
            reason: reason.to_string(),
            source_event: None,
        });

        record.previous_score = old_score;
        record.last_updated = Utc::now();
    }

    /// Compute the weighted trust score from factors
    pub fn compute_score(&self, record: &TrustRecord) -> f64 {
        let weighted_sum: f64 = record
            .factors
            .iter()
            .map(|f| f.weight * f.value * 100.0)
            .sum();
        weighted_sum.min(100.0).max(0.0)
    }

    /// Update a factor value
    pub fn update_factor(
        &self,
        record: &mut TrustRecord,
        factor_name: &str,
        new_value: f64,
    ) {
        if let Some(factor) = record.factors.iter_mut().find(|f| f.name == factor_name) {
            factor.value = new_value.min(1.0).max(0.0);
        }
        let new_score = self.compute_score(record);
        let old_score = record.current_score;
        record.previous_score = old_score;
        record.current_score = new_score;
        record.last_updated = Utc::now();
    }

    /// Check if trust has drifted significantly (for alerting)
    pub fn is_drifting(&self, record: &TrustRecord, threshold: f64) -> bool {
        (record.previous_score - record.current_score).abs() >= threshold
    }

    /// Get trust level classification
    pub fn trust_level(score: f64) -> TrustLevel {
        if score > 80.0 {
            TrustLevel::High
        } else if score > 40.0 {
            TrustLevel::Medium
        } else {
            TrustLevel::Low
        }
    }
}

impl Default for TrustEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustLevel {
    High,
    Medium,
    Low,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trust_engine() {
        let engine = TrustEngine::new();
        let mut record = engine.create_record(Uuid::new_v4(), TrustEntityType::Asset);

        assert_eq!(record.current_score, 100.0);

        engine.apply_penalty(&mut record, 20.0, "Unknown process detected", None);
        assert_eq!(record.current_score, 80.0);
        assert_eq!(record.previous_score, 100.0);

        engine.apply_recovery(&mut record, 5.0, "Normal behavior observed");
        assert_eq!(record.current_score, 85.0);

        assert_eq!(record.history.len(), 2);
    }

    #[test]
    fn test_trust_levels() {
        assert_eq!(TrustEngine::trust_level(90.0), TrustLevel::High);
        assert_eq!(TrustEngine::trust_level(60.0), TrustLevel::Medium);
        assert_eq!(TrustEngine::trust_level(20.0), TrustLevel::Low);
    }

    #[test]
    fn test_drift_detection() {
        let engine = TrustEngine::new();
        let mut record = engine.create_record(Uuid::new_v4(), TrustEntityType::Asset);

        engine.apply_penalty(&mut record, 15.0, "Anomaly burst", None);
        assert!(engine.is_drifting(&record, 10.0));
        assert!(!engine.is_drifting(&record, 20.0));
    }
}

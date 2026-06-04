//! Temporal pattern recognition — periodic activity, sequences, off-hours anomalies.

use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeriodicPattern {
    pub entity: String,
    pub period_seconds: f64,
    pub confidence: f64,
    pub sample_count: usize,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencePattern {
    pub event_a: String,
    pub event_b: String,
    pub avg_delay_seconds: f64,
    pub occurrence_count: usize,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffHoursAnomaly {
    pub entity: String,
    pub event_type: String,
    pub timestamp: DateTime<Utc>,
    pub expected_hours: (u32, u32),
    pub actual_hour: u32,
    pub day_of_week: String,
}

pub struct TemporalPatternRecognizer {
    business_hours: (u32, u32),
    business_days: Vec<u32>,
}

impl TemporalPatternRecognizer {
    pub fn new() -> Self {
        Self { business_hours: (9, 17), business_days: vec![1, 2, 3, 4, 5] }
    }

    /// Detect off-hours activity.
    pub fn detect_off_hours(&self, entity: &str, events: &[(String, DateTime<Utc>)]) -> Vec<OffHoursAnomaly> {
        events.iter().filter_map(|(event_type, ts)| {
            let hour = ts.hour();
            let dow = ts.weekday().num_days_from_monday() + 1;
            let is_off_hours = hour < self.business_hours.0 || hour >= self.business_hours.1;
            let is_weekend = !self.business_days.contains(&dow);

            if is_off_hours || is_weekend {
                Some(OffHoursAnomaly {
                    entity: entity.to_string(),
                    event_type: event_type.clone(),
                    timestamp: *ts,
                    expected_hours: self.business_hours,
                    actual_hour: hour,
                    day_of_week: ts.weekday().to_string(),
                })
            } else { None }
        }).collect()
    }

    /// Find periodic patterns in timestamps.
    pub fn find_periodic_patterns(&self, entity: &str, timestamps: &[DateTime<Utc>]) -> Vec<PeriodicPattern> {
        if timestamps.len() < 5 { return Vec::new(); }

        let mut sorted = timestamps.to_vec();
        sorted.sort();

        // Compute intervals
        let intervals: Vec<f64> = sorted.windows(2)
            .map(|w| (w[1] - w[0]).num_seconds() as f64)
            .collect();

        if intervals.is_empty() { return Vec::new(); }

        let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
        let variance = intervals.iter().map(|i| (i - mean).powi(2)).sum::<f64>() / intervals.len() as f64;
        let cv = variance.sqrt() / mean.max(1.0);

        let mut patterns = Vec::new();
        if cv < 0.3 && mean > 10.0 {
            patterns.push(PeriodicPattern {
                entity: entity.to_string(),
                period_seconds: mean,
                confidence: 1.0 - cv,
                sample_count: timestamps.len(),
                description: format!("Regular interval ~{:.0}s detected (CV={:.2})", mean, cv),
            });
        }
        patterns
    }
}

impl Default for TemporalPatternRecognizer {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn test_off_hours_detection() {
        let recognizer = TemporalPatternRecognizer::new();
        let base = Utc::now().date_naive().and_hms_opt(3, 0, 0).unwrap().and_utc();
        let events = vec![("login".to_string(), base)];
        let anomalies = recognizer.detect_off_hours("user1", &events);
        assert_eq!(anomalies.len(), 1);
    }

    #[test]
    fn test_periodic_pattern() {
        let recognizer = TemporalPatternRecognizer::new();
        let base = Utc::now();
        let timestamps: Vec<DateTime<Utc>> = (0..20).map(|i| base + Duration::seconds(i * 60)).collect();
        let patterns = recognizer.find_periodic_patterns("beacon", &timestamps);
        assert!(!patterns.is_empty());
        assert!((patterns[0].period_seconds - 60.0).abs() < 5.0);
    }
}

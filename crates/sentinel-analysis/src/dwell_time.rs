//! Dwell time analysis — how long threats went undetected.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DwellTimeResult {
    pub case_id: Uuid,
    pub first_evidence: DateTime<Utc>,
    pub detection_time: DateTime<Utc>,
    pub dwell_time: Duration,
    pub dwell_hours: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DwellTimeTrend {
    pub measurements: Vec<DwellTimeResult>,
    pub mean_hours: f64,
    pub median_hours: f64,
    pub trend: TrendDirection,
    pub improvement_percentage: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TrendDirection { Improving, Worsening, Stable }

pub struct DwellTimeAnalyzer;

impl DwellTimeAnalyzer {
    pub fn new() -> Self { Self }

    pub fn calculate(&self, case_id: Uuid, first_evidence: DateTime<Utc>, detection_time: DateTime<Utc>) -> DwellTimeResult {
        let dwell = detection_time - first_evidence;
        DwellTimeResult {
            case_id, first_evidence, detection_time,
            dwell_time: dwell,
            dwell_hours: dwell.num_minutes() as f64 / 60.0,
        }
    }

    pub fn compute_trend(&self, results: &[DwellTimeResult]) -> DwellTimeTrend {
        let hours: Vec<f64> = results.iter().map(|r| r.dwell_hours).collect();
        let mean = if hours.is_empty() { 0.0 } else { hours.iter().sum::<f64>() / hours.len() as f64 };
        let median = if hours.is_empty() { 0.0 } else {
            let mut sorted = hours.clone();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
            sorted[sorted.len() / 2]
        };

        let trend = if hours.len() >= 4 {
            let first_half: f64 = hours[..hours.len()/2].iter().sum::<f64>() / (hours.len()/2) as f64;
            let second_half: f64 = hours[hours.len()/2..].iter().sum::<f64>() / (hours.len() - hours.len()/2) as f64;
            if second_half < first_half * 0.9 { TrendDirection::Improving }
            else if second_half > first_half * 1.1 { TrendDirection::Worsening }
            else { TrendDirection::Stable }
        } else { TrendDirection::Stable };

        DwellTimeTrend { measurements: results.to_vec(), mean_hours: mean, median_hours: median, trend, improvement_percentage: None }
    }
}

impl Default for DwellTimeAnalyzer {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dwell_time() {
        let analyzer = DwellTimeAnalyzer::new();
        let first = Utc::now() - Duration::hours(48);
        let detected = Utc::now();
        let result = analyzer.calculate(Uuid::new_v4(), first, detected);
        assert!((result.dwell_hours - 48.0).abs() < 1.0);
    }
}

//! Time series anomaly detection.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSeriesPoint { pub timestamp: DateTime<Utc>, pub value: f64 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePoint { pub timestamp: DateTime<Utc>, pub before_mean: f64, pub after_mean: f64, pub significance: f64 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeasonalDecomposition { pub trend: Vec<f64>, pub seasonal: Vec<f64>, pub residual: Vec<f64> }

pub struct TimeSeriesEngine;

impl TimeSeriesEngine {
    pub fn new() -> Self { Self }

    /// Detect changepoints in a time series.
    pub fn detect_changepoints(&self, series: &[TimeSeriesPoint], threshold: f64) -> Vec<ChangePoint> {
        if series.len() < 10 { return Vec::new(); }
        let mut changepoints = Vec::new();
        let window = 5;
        for i in window..series.len()-window {
            let before: f64 = series[i-window..i].iter().map(|p| p.value).sum::<f64>() / window as f64;
            let after: f64 = series[i..i+window].iter().map(|p| p.value).sum::<f64>() / window as f64;
            let change = (after - before).abs() / before.max(1.0);
            if change > threshold {
                changepoints.push(ChangePoint {
                    timestamp: series[i].timestamp,
                    before_mean: before, after_mean: after, significance: change,
                });
            }
        }
        changepoints
    }

    /// Compute simple moving average.
    pub fn moving_average(&self, series: &[f64], window: usize) -> Vec<f64> {
        if series.len() < window { return Vec::new(); }
        series.windows(window).map(|w| w.iter().sum::<f64>() / window as f64).collect()
    }
}

impl Default for TimeSeriesEngine { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn test_changepoint_detection() {
        let engine = TimeSeriesEngine::new();
        let base = Utc::now();
        let mut series: Vec<TimeSeriesPoint> = (0..10).map(|i| TimeSeriesPoint {
            timestamp: base + Duration::hours(i), value: 10.0,
        }).collect();
        series.extend((10..20).map(|i| TimeSeriesPoint {
            timestamp: base + Duration::hours(i), value: 50.0,
        }));
        let points = engine.detect_changepoints(&series, 0.5);
        assert!(!points.is_empty());
    }

    #[test]
    fn test_moving_average() {
        let engine = TimeSeriesEngine::new();
        let result = engine.moving_average(&[1.0, 2.0, 3.0, 4.0, 5.0], 3);
        assert_eq!(result.len(), 3);
        assert!((result[0] - 2.0).abs() < 0.01);
    }
}

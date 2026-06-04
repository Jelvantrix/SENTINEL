//! Adaptive baseline learning — adjusts baselines over time as patterns evolve.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Adaptive baseline for a metric.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdaptiveBaseline {
    /// Metric name.
    pub metric: String,
    /// Current mean value.
    pub mean: f64,
    /// Current standard deviation.
    pub std_dev: f64,
    /// Number of observations.
    pub observations: u64,
    /// Last update time.
    pub last_updated: DateTime<Utc>,
    /// Learning rate (0.0–1.0, higher = faster adaptation).
    pub learning_rate: f64,
    /// Minimum observations before baseline is considered stable.
    pub min_observations: u64,
}

impl AdaptiveBaseline {
    /// Create a new adaptive baseline.
    pub fn new(metric: &str, learning_rate: f64) -> Self {
        Self {
            metric: metric.to_string(),
            mean: 0.0, std_dev: 0.0, observations: 0,
            last_updated: Utc::now(), learning_rate,
            min_observations: 100,
        }
    }

    /// Update baseline with a new observation using exponential moving average.
    pub fn observe(&mut self, value: f64) {
        self.observations += 1;
        if self.observations == 1 {
            self.mean = value;
            self.std_dev = 0.0;
        } else {
            let alpha = self.learning_rate;
            let delta = value - self.mean;
            self.mean += alpha * delta;
            self.std_dev = ((1.0 - alpha) * (self.std_dev * self.std_dev + alpha * delta * delta)).sqrt();
        }
        self.last_updated = Utc::now();
    }

    /// Check if a value is anomalous (beyond n standard deviations).
    pub fn is_anomalous(&self, value: f64, sigma_threshold: f64) -> bool {
        if self.observations < self.min_observations { return false; }
        if self.std_dev < f64::EPSILON { return false; }
        let z_score = (value - self.mean).abs() / self.std_dev;
        z_score > sigma_threshold
    }

    /// Is the baseline stable enough for anomaly detection?
    pub fn is_stable(&self) -> bool {
        self.observations >= self.min_observations
    }
}

/// Peer group anomaly detection — compare entities against their peer group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerGroup {
    /// Group identifier.
    pub group_id: String,
    /// Member entity IDs.
    pub members: Vec<String>,
    /// Per-metric baselines for the group.
    pub baselines: HashMap<String, AdaptiveBaseline>,
}

impl PeerGroup {
    /// Create a new peer group.
    pub fn new(group_id: &str) -> Self {
        Self { group_id: group_id.to_string(), members: Vec::new(), baselines: HashMap::new() }
    }

    /// Add a member to the group.
    pub fn add_member(&mut self, entity_id: &str) {
        if !self.members.contains(&entity_id.to_string()) {
            self.members.push(entity_id.to_string());
        }
    }

    /// Update a metric for the group.
    pub fn observe_metric(&mut self, metric: &str, value: f64) {
        let baseline = self.baselines.entry(metric.to_string())
            .or_insert_with(|| AdaptiveBaseline::new(metric, 0.05));
        baseline.observe(value);
    }

    /// Check if a value is anomalous for this group.
    pub fn is_anomalous(&self, metric: &str, value: f64, sigma: f64) -> bool {
        self.baselines.get(metric).map_or(false, |b| b.is_anomalous(value, sigma))
    }
}

/// Seasonal pattern detector — detects time-based patterns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeasonalPattern {
    /// Hour-of-day distribution (24 buckets).
    pub hourly_dist: [f64; 24],
    /// Day-of-week distribution (7 buckets).
    pub daily_dist: [f64; 7],
    /// Total observations.
    pub total_observations: u64,
}

impl SeasonalPattern {
    /// Create a new seasonal pattern tracker.
    pub fn new() -> Self {
        Self { hourly_dist: [0.0; 24], daily_dist: [0.0; 7], total_observations: 0 }
    }

    /// Record an observation at a timestamp.
    pub fn observe(&mut self, timestamp: &DateTime<Utc>) {
        let hour = timestamp.format("%H").to_string().parse::<usize>().unwrap_or(0);
        let day = timestamp.format("%u").to_string().parse::<usize>().unwrap_or(1) - 1;
        self.hourly_dist[hour] += 1.0;
        self.daily_dist[day] += 1.0;
        self.total_observations += 1;
    }

    /// Get the expected frequency ratio for a given hour.
    pub fn expected_hourly_ratio(&self, hour: usize) -> f64 {
        if self.total_observations == 0 || hour >= 24 { return 0.0; }
        self.hourly_dist[hour] / self.total_observations as f64
    }

    /// Check if an hour is unusual (activity < threshold ratio of total).
    pub fn is_unusual_hour(&self, hour: usize, threshold: f64) -> bool {
        if self.total_observations < 100 { return false; }
        self.expected_hourly_ratio(hour) < threshold
    }
}

impl Default for SeasonalPattern {
    fn default() -> Self { Self::new() }
}

/// Feedback learning engine — adjusts detection thresholds based on analyst decisions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackEngine {
    /// Rule ID → (true positives, false positives).
    pub rule_feedback: HashMap<String, (u32, u32)>,
}

impl FeedbackEngine {
    /// Create a new feedback engine.
    pub fn new() -> Self {
        Self { rule_feedback: HashMap::new() }
    }

    /// Record a true positive for a rule.
    pub fn record_true_positive(&mut self, rule_id: &str) {
        let entry = self.rule_feedback.entry(rule_id.to_string()).or_insert((0, 0));
        entry.0 += 1;
    }

    /// Record a false positive for a rule.
    pub fn record_false_positive(&mut self, rule_id: &str) {
        let entry = self.rule_feedback.entry(rule_id.to_string()).or_insert((0, 0));
        entry.1 += 1;
    }

    /// Get false positive rate for a rule.
    pub fn false_positive_rate(&self, rule_id: &str) -> Option<f64> {
        let (tp, fp) = self.rule_feedback.get(rule_id)?;
        let total = tp + fp;
        if total == 0 { return None; }
        Some(*fp as f64 / total as f64)
    }

    /// Suggest threshold adjustment based on feedback.
    pub fn suggest_adjustment(&self, rule_id: &str) -> Option<ThresholdAdjustment> {
        let fpr = self.false_positive_rate(rule_id)?;
        if fpr > 0.5 {
            Some(ThresholdAdjustment { rule_id: rule_id.to_string(), direction: AdjustDirection::Increase, magnitude: 0.2, reason: format!("High FPR: {fpr:.2}") })
        } else if fpr < 0.05 {
            Some(ThresholdAdjustment { rule_id: rule_id.to_string(), direction: AdjustDirection::Decrease, magnitude: 0.1, reason: format!("Very low FPR: {fpr:.2}") })
        } else { None }
    }
}

impl Default for FeedbackEngine {
    fn default() -> Self { Self::new() }
}

/// Threshold adjustment suggestion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdAdjustment {
    /// Rule to adjust.
    pub rule_id: String,
    /// Direction of adjustment.
    pub direction: AdjustDirection,
    /// Magnitude of adjustment.
    pub magnitude: f64,
    /// Reason for adjustment.
    pub reason: String,
}

/// Adjustment direction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AdjustDirection { Increase, Decrease }

/// Predictive risk scorer — estimates future risk based on current trajectory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredictiveRisk {
    /// Historical risk scores.
    pub history: Vec<(DateTime<Utc>, f64)>,
    /// Current risk score.
    pub current_risk: f64,
    /// Predicted risk (next period).
    pub predicted_risk: f64,
    /// Trend direction.
    pub trend: RiskTrend,
}

/// Risk trend direction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RiskTrend { Increasing, Decreasing, Stable }

impl PredictiveRisk {
    /// Create from historical data.
    pub fn from_history(history: Vec<(DateTime<Utc>, f64)>) -> Self {
        let current = history.last().map(|(_, v)| *v).unwrap_or(0.0);
        let predicted = if history.len() >= 3 {
            let recent: Vec<f64> = history.iter().rev().take(5).map(|(_, v)| *v).collect();
            let avg_delta = if recent.len() > 1 {
                recent.windows(2).map(|w| w[0] - w[1]).sum::<f64>() / (recent.len() - 1) as f64
            } else { 0.0 };
            f64::max(0.0, f64::min(current + avg_delta, 100.0))
        } else { current };

        let trend = if history.len() < 3 {
            RiskTrend::Stable
        } else {
            let recent_avg: f64 = history.iter().rev().take(3).map(|(_, v)| *v).sum::<f64>() / 3.0;
            let older_avg: f64 = history.iter().rev().skip(3).take(3).map(|(_, v)| *v).sum::<f64>() / 3.0_f64.min(history.len() as f64 - 3.0).max(1.0);
            if recent_avg > older_avg * 1.1 { RiskTrend::Increasing }
            else if recent_avg < older_avg * 0.9 { RiskTrend::Decreasing }
            else { RiskTrend::Stable }
        };

        Self { history, current_risk: current, predicted_risk: predicted, trend }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_adaptive_baseline() {
        let mut baseline = AdaptiveBaseline::new("cpu_usage", 0.1);
        baseline.min_observations = 5;
        for i in 0..20 { baseline.observe(50.0 + (i as f64 % 3.0)); }
        assert!(baseline.is_stable());
        assert!(!baseline.is_anomalous(51.0, 3.0));
        assert!(baseline.is_anomalous(200.0, 3.0));
    }

    #[test]
    fn test_peer_group() {
        let mut group = PeerGroup::new("workstations");
        group.add_member("ws-01");
        group.add_member("ws-02");
        for i in 0..200 { group.observe_metric("login_count", 5.0 + (i as f64 % 2.0)); }
        assert!(group.is_anomalous("login_count", 500.0, 3.0));
    }

    #[test]
    fn test_feedback_engine() {
        let mut engine = FeedbackEngine::new();
        for _ in 0..8 { engine.record_true_positive("rule-1"); }
        for _ in 0..2 { engine.record_false_positive("rule-1"); }
        let fpr = engine.false_positive_rate("rule-1").unwrap();
        assert!((fpr - 0.2).abs() < 0.01);
    }

    #[test]
    fn test_seasonal_pattern() {
        let mut pattern = SeasonalPattern::new();
        for _ in 0..200 {
            let ts = Utc::now();
            pattern.observe(&ts);
        }
        assert_eq!(pattern.total_observations, 200);
    }

    #[test]
    fn test_predictive_risk() {
        let history = vec![
            (Utc::now(), 10.0), (Utc::now(), 20.0), (Utc::now(), 30.0),
            (Utc::now(), 40.0), (Utc::now(), 50.0), (Utc::now(), 60.0),
        ];
        let risk = PredictiveRisk::from_history(history);
        assert_eq!(risk.current_risk, 60.0);
        assert_eq!(risk.trend, RiskTrend::Increasing);
    }
}

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Score aggregation — combines multiple event scores into case-level,
/// asset-level, and org-level risk assessments.
pub struct ScoreAggregator;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedScore {
    pub entity_id: Uuid,
    pub entity_type: String,
    pub composite_score: f64,
    pub event_count: usize,
    pub max_score: f64,
    pub mean_score: f64,
    pub median_score: f64,
    pub trend: ScoreTrend,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScoreTrend {
    Rising,
    Stable,
    Declining,
}

impl ScoreAggregator {
    pub fn new() -> Self {
        Self
    }

    /// Aggregate scores for an entity from multiple events
    pub fn aggregate(&self, entity_id: Uuid, entity_type: &str, scores: &[f64]) -> AggregatedScore {
        let count = scores.len();
        if count == 0 {
            return AggregatedScore {
                entity_id,
                entity_type: entity_type.to_string(),
                composite_score: 0.0,
                event_count: 0,
                max_score: 0.0,
                mean_score: 0.0,
                median_score: 0.0,
                trend: ScoreTrend::Stable,
            };
        }

        let max_score = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let sum: f64 = scores.iter().sum();
        let mean_score = sum / count as f64;

        let mut sorted = scores.to_vec();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median_score = if count % 2 == 0 {
            (sorted[count / 2 - 1] + sorted[count / 2]) / 2.0
        } else {
            sorted[count / 2]
        };

        // Composite: weighted blend (max has heavy influence)
        let composite_score = (max_score * 0.5 + mean_score * 0.3 + median_score * 0.2).min(10.0);

        // Trend detection from most recent half
        let trend = if count >= 4 {
            let mid = count / 2;
            let first_half_mean: f64 = scores[..mid].iter().sum::<f64>() / mid as f64;
            let second_half_mean: f64 = scores[mid..].iter().sum::<f64>() / (count - mid) as f64;
            if second_half_mean > first_half_mean + 1.0 {
                ScoreTrend::Rising
            } else if second_half_mean < first_half_mean - 1.0 {
                ScoreTrend::Declining
            } else {
                ScoreTrend::Stable
            }
        } else {
            ScoreTrend::Stable
        };

        AggregatedScore {
            entity_id,
            entity_type: entity_type.to_string(),
            composite_score,
            event_count: count,
            max_score,
            mean_score,
            median_score,
            trend,
        }
    }

    /// Rank entities by their aggregate scores
    pub fn rank(&self, aggregates: &mut [AggregatedScore]) {
        aggregates.sort_by(|a, b| {
            b.composite_score
                .partial_cmp(&a.composite_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }
}

impl Default for ScoreAggregator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aggregation() {
        let agg = ScoreAggregator::new();
        let scores = vec![3.0, 5.0, 7.0, 9.0];

        let result = agg.aggregate(Uuid::new_v4(), "asset", &scores);
        assert_eq!(result.event_count, 4);
        assert_eq!(result.max_score, 9.0);
        assert!(result.mean_score > 5.0);
    }

    #[test]
    fn test_empty_aggregation() {
        let agg = ScoreAggregator::new();
        let result = agg.aggregate(Uuid::new_v4(), "asset", &[]);
        assert_eq!(result.composite_score, 0.0);
        assert_eq!(result.trend, ScoreTrend::Stable);
    }

    #[test]
    fn test_trend_detection() {
        let agg = ScoreAggregator::new();
        let rising = vec![1.0, 2.0, 5.0, 8.0];
        let result = agg.aggregate(Uuid::new_v4(), "host", &rising);
        assert_eq!(result.trend, ScoreTrend::Rising);
    }
}

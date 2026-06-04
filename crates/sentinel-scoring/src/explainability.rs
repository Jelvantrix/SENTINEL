use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Explainability engine — provides human-readable explanations
/// for why an event/alert scored the way it did. (Principle P5)
pub struct ExplainabilityEngine;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreExplanation {
    pub event_id: Uuid,
    pub final_score: f64,
    pub factors: Vec<ScoringFactor>,
    pub narrative: String,
    pub confidence: f64,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringFactor {
    pub factor_name: String,
    pub factor_type: FactorType,
    pub weight: f64,
    pub raw_value: f64,
    pub weighted_value: f64,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FactorType {
    BaselineDev,
    RuleMatch,
    AncestryAnomaly,
    NetworkAnomaly,
    PrivilegeEscalation,
    TimeAnomaly,
    FrequencyAnomaly,
    ManualAdjustment,
}

impl ExplainabilityEngine {
    pub fn new() -> Self {
        Self
    }

    /// Generate a score explanation from a list of factors
    pub fn explain(&self, event_id: Uuid, factors: Vec<ScoringFactor>) -> ScoreExplanation {
        let total_weight: f64 = factors.iter().map(|f| f.weight).sum();
        let weighted_sum: f64 = factors.iter().map(|f| f.weighted_value).sum();
        let final_score = if total_weight > 0.0 {
            (weighted_sum / total_weight).min(10.0).max(0.0)
        } else {
            0.0
        };

        let confidence = self.compute_confidence(&factors);
        let narrative = self.generate_narrative(&factors, final_score);
        let recommendations = self.generate_recommendations(&factors);

        ScoreExplanation {
            event_id,
            final_score,
            factors,
            narrative,
            confidence,
            recommendations,
        }
    }

    fn compute_confidence(&self, factors: &[ScoringFactor]) -> f64 {
        if factors.is_empty() {
            return 0.0;
        }
        // Confidence increases with more evidence factors
        let factor_count = factors.len() as f64;
        let base_confidence = (factor_count / 5.0).min(1.0);

        // Boost confidence if multiple factor types agree
        let unique_types: std::collections::HashSet<_> =
            factors.iter().map(|f| &f.factor_type).collect();
        let type_diversity = (unique_types.len() as f64 / 4.0).min(1.0);

        (base_confidence * 0.6 + type_diversity * 0.4).min(1.0)
    }

    fn generate_narrative(&self, factors: &[ScoringFactor], score: f64) -> String {
        if factors.is_empty() {
            return "No scoring factors available".to_string();
        }

        let severity_word = match score as u8 {
            0..=2 => "low-risk",
            3..=5 => "moderate-risk",
            6..=7 => "elevated-risk",
            8..=9 => "high-risk",
            _ => "critical-risk",
        };

        let top_factor = factors
            .iter()
            .max_by(|a, b| a.weighted_value.partial_cmp(&b.weighted_value).unwrap_or(std::cmp::Ordering::Equal))
            .unwrap();

        format!(
            "This event is scored as {} ({:.1}/10). The primary factor is: {}. {}",
            severity_word,
            score,
            top_factor.factor_name,
            top_factor.explanation
        )
    }

    fn generate_recommendations(&self, factors: &[ScoringFactor]) -> Vec<String> {
        let mut recs = Vec::new();

        for factor in factors {
            match factor.factor_type {
                FactorType::BaselineDev if factor.raw_value > 5.0 => {
                    recs.push("Investigate baseline deviation — verify if behavior is expected".to_string());
                }
                FactorType::AncestryAnomaly => {
                    recs.push("Review process ancestry tree for unusual parent-child relationships".to_string());
                }
                FactorType::PrivilegeEscalation => {
                    recs.push("Check for unauthorized privilege escalation — review access grants".to_string());
                }
                FactorType::NetworkAnomaly => {
                    recs.push("Analyze network connections to unknown destinations".to_string());
                }
                _ => {}
            }
        }

        recs
    }
}

impl Default for ExplainabilityEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_explanation_generation() {
        let engine = ExplainabilityEngine::new();

        let factors = vec![
            ScoringFactor {
                factor_name: "Unusual process ancestry".to_string(),
                factor_type: FactorType::AncestryAnomaly,
                weight: 0.4,
                raw_value: 8.0,
                weighted_value: 3.2,
                explanation: "cmd.exe spawned by Excel.exe".to_string(),
            },
            ScoringFactor {
                factor_name: "Baseline deviation".to_string(),
                factor_type: FactorType::BaselineDev,
                weight: 0.3,
                raw_value: 7.0,
                weighted_value: 2.1,
                explanation: "Process never seen on this host".to_string(),
            },
        ];

        let explanation = engine.explain(Uuid::new_v4(), factors);
        assert!(explanation.final_score > 0.0);
        assert!(!explanation.narrative.is_empty());
        assert!(!explanation.recommendations.is_empty());
        assert!(explanation.confidence > 0.0);
    }
}

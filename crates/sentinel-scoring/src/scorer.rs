use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The scoring and explanation engine (Layer 8).
/// Computes risk scores, confidence, and generates human-readable explanations.
pub struct ScoringEngine {
    weights: ScoringWeights,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoringWeights {
    pub asset_criticality_weight: f32,
    pub impact_class_weight: f32,
    pub confidence_weight: f32,
    pub baseline_deviation_weight: f32,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            asset_criticality_weight: 0.3,
            impact_class_weight: 0.3,
            confidence_weight: 0.2,
            baseline_deviation_weight: 0.2,
        }
    }
}

/// A scored finding with full explanation chain
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoredFinding {
    pub finding_id: Uuid,
    pub severity: u8,
    pub confidence: f32,
    pub risk_score: f32,
    pub explanation_chain: Vec<ExplanationStep>,
    pub false_positive_probability: f32,
}

/// A single step in the explanation chain (P5 — Explainability)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplanationStep {
    pub step: String,
    pub evidence: String,
    pub contribution: f32,
}

/// Input for scoring computation
#[derive(Debug, Clone)]
pub struct ScoringInput {
    pub event_severity: u8,
    pub rule_confidence: f32,
    pub asset_criticality: u8,
    pub baseline_deviation: f32,
    pub evidence_count: u32,
}

impl ScoringEngine {
    pub fn new() -> Self {
        Self {
            weights: ScoringWeights::default(),
        }
    }

    pub fn with_weights(weights: ScoringWeights) -> Self {
        Self { weights }
    }

    /// Compute a risk score from multiple inputs
    pub fn compute_risk_score(&self, input: &ScoringInput) -> ScoredFinding {
        let mut explanation = Vec::new();

        let severity_normalized = input.event_severity as f32 / 10.0;
        explanation.push(ExplanationStep {
            step: "Event severity".to_string(),
            evidence: format!("Base severity: {}/10", input.event_severity),
            contribution: severity_normalized * self.weights.impact_class_weight,
        });

        let confidence_factor = input.rule_confidence;
        explanation.push(ExplanationStep {
            step: "Rule confidence".to_string(),
            evidence: format!(
                "Detection confidence: {:.0}%",
                input.rule_confidence * 100.0
            ),
            contribution: confidence_factor * self.weights.confidence_weight,
        });

        let criticality_normalized = input.asset_criticality as f32 / 5.0;
        explanation.push(ExplanationStep {
            step: "Asset criticality".to_string(),
            evidence: format!("Asset tier: {}/5", input.asset_criticality),
            contribution: criticality_normalized * self.weights.asset_criticality_weight,
        });

        let deviation_factor = input.baseline_deviation.min(1.0);
        explanation.push(ExplanationStep {
            step: "Baseline deviation".to_string(),
            evidence: format!("Deviation score: {:.2}", input.baseline_deviation),
            contribution: deviation_factor * self.weights.baseline_deviation_weight,
        });

        let risk_score = (severity_normalized * self.weights.impact_class_weight
            + confidence_factor * self.weights.confidence_weight
            + criticality_normalized * self.weights.asset_criticality_weight
            + deviation_factor * self.weights.baseline_deviation_weight)
            .min(1.0);

        let evidence_penalty = if input.evidence_count < 2 { 0.2 } else { 0.0 };
        let fp_probability = (1.0 - input.rule_confidence) * 0.5 + evidence_penalty;

        ScoredFinding {
            finding_id: Uuid::new_v4(),
            severity: input.event_severity,
            confidence: input.rule_confidence,
            risk_score,
            explanation_chain: explanation,
            false_positive_probability: fp_probability.min(1.0),
        }
    }

    /// Compute trust score delta for an entity based on a finding
    pub fn compute_trust_delta(&self, _current_trust: u8, finding_severity: u8) -> i8 {
        match finding_severity {
            9..=10 => -15,
            7..=8 => -10,
            4..=6 => -5,
            1..=3 => -2,
            _ => 0,
        }
    }
}

impl Default for ScoringEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_risk_scoring() {
        let engine = ScoringEngine::new();
        let input = ScoringInput {
            event_severity: 8,
            rule_confidence: 0.9,
            asset_criticality: 4,
            baseline_deviation: 0.8,
            evidence_count: 3,
        };

        let result = engine.compute_risk_score(&input);
        assert!(result.risk_score > 0.0);
        assert!(result.risk_score <= 1.0);
        assert_eq!(result.severity, 8);
        assert!(!result.explanation_chain.is_empty());
    }

    #[test]
    fn test_low_severity_scoring() {
        let engine = ScoringEngine::new();
        let input = ScoringInput {
            event_severity: 2,
            rule_confidence: 0.5,
            asset_criticality: 1,
            baseline_deviation: 0.1,
            evidence_count: 1,
        };

        let result = engine.compute_risk_score(&input);
        assert!(result.risk_score < 0.5);
        assert!(result.false_positive_probability > 0.0);
    }

    #[test]
    fn test_trust_delta() {
        let engine = ScoringEngine::new();
        assert_eq!(engine.compute_trust_delta(80, 9), -15);
        assert_eq!(engine.compute_trust_delta(80, 7), -10);
        assert_eq!(engine.compute_trust_delta(80, 5), -5);
        assert_eq!(engine.compute_trust_delta(80, 2), -2);
    }

    #[test]
    fn test_explanation_chain_completeness() {
        let engine = ScoringEngine::new();
        let input = ScoringInput {
            event_severity: 6,
            rule_confidence: 0.8,
            asset_criticality: 3,
            baseline_deviation: 0.5,
            evidence_count: 2,
        };

        let result = engine.compute_risk_score(&input);
        assert_eq!(result.explanation_chain.len(), 4);
    }
}

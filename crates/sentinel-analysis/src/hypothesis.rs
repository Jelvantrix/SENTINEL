//! Structured hypothesis management with Bayesian evidence evaluation.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: Uuid,
    pub case_id: Uuid,
    pub title: String,
    pub description: String,
    pub prior_probability: f64,
    pub evidence_items: Vec<EvidenceItem>,
    pub status: HypothesisStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus { Active, Confirmed, Rejected, Superseded }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub id: Uuid,
    pub description: String,
    pub direction: EvidenceDirection,
    pub weight: f64,
    pub source: String,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceDirection { For, Against, Neutral }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HypothesisPosterior {
    pub hypothesis_id: Uuid,
    pub prior: f64,
    pub posterior: f64,
    pub evidence_count: usize,
    pub supporting_count: usize,
    pub opposing_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedHypothesis {
    pub hypothesis: Hypothesis,
    pub posterior: f64,
    pub rank: usize,
}

pub struct HypothesisEngine {
    hypotheses: Vec<Hypothesis>,
}

impl HypothesisEngine {
    pub fn new() -> Self { Self { hypotheses: Vec::new() } }

    pub fn create_hypothesis(&mut self, title: &str, description: &str, case_id: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        self.hypotheses.push(Hypothesis {
            id, case_id, title: title.to_string(), description: description.to_string(),
            prior_probability: 0.5, evidence_items: Vec::new(),
            status: HypothesisStatus::Active,
            created_at: Utc::now(), updated_at: Utc::now(),
        });
        id
    }

    pub fn add_evidence(&mut self, hyp_id: Uuid, description: &str, direction: EvidenceDirection, weight: f64) {
        if let Some(hyp) = self.hypotheses.iter_mut().find(|h| h.id == hyp_id) {
            hyp.evidence_items.push(EvidenceItem {
                id: Uuid::new_v4(), description: description.to_string(),
                direction, weight: weight.clamp(0.0, 1.0),
                source: "analyst".to_string(), added_at: Utc::now(),
            });
            hyp.updated_at = Utc::now();
        }
    }

    pub fn evaluate(&self, hyp_id: Uuid) -> Option<HypothesisPosterior> {
        let hyp = self.hypotheses.iter().find(|h| h.id == hyp_id)?;
        let mut posterior = hyp.prior_probability;
        let mut supporting = 0usize;
        let mut opposing = 0usize;

        for evidence in &hyp.evidence_items {
            match evidence.direction {
                EvidenceDirection::For => {
                    posterior = posterior + (1.0 - posterior) * evidence.weight * 0.3;
                    supporting += 1;
                }
                EvidenceDirection::Against => {
                    posterior = posterior * (1.0 - evidence.weight * 0.3);
                    opposing += 1;
                }
                EvidenceDirection::Neutral => {}
            }
        }

        Some(HypothesisPosterior {
            hypothesis_id: hyp_id, prior: hyp.prior_probability,
            posterior: posterior.clamp(0.0, 1.0),
            evidence_count: hyp.evidence_items.len(),
            supporting_count: supporting, opposing_count: opposing,
        })
    }

    pub fn competing_hypotheses(&self, case_id: Uuid) -> Vec<RankedHypothesis> {
        let mut ranked: Vec<RankedHypothesis> = self.hypotheses.iter()
            .filter(|h| h.case_id == case_id)
            .filter_map(|h| {
                let eval = self.evaluate(h.id)?;
                Some(RankedHypothesis { hypothesis: h.clone(), posterior: eval.posterior, rank: 0 })
            })
            .collect();
        ranked.sort_by(|a, b| b.posterior.partial_cmp(&a.posterior).unwrap());
        for (i, r) in ranked.iter_mut().enumerate() { r.rank = i + 1; }
        ranked
    }
}

impl Default for HypothesisEngine {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hypothesis_engine() {
        let mut engine = HypothesisEngine::new();
        let case_id = Uuid::new_v4();
        let h1 = engine.create_hypothesis("Supply chain", "npm package compromise", case_id);
        let h2 = engine.create_hypothesis("Phishing", "Email attachment", case_id);

        engine.add_evidence(h1, "npm audit shows new dependency", EvidenceDirection::For, 0.7);
        engine.add_evidence(h1, "No email indicators found", EvidenceDirection::Against, 0.3);
        engine.add_evidence(h2, "Suspicious email received", EvidenceDirection::For, 0.8);

        let eval1 = engine.evaluate(h1).unwrap();
        assert!(eval1.posterior > 0.4);

        let ranked = engine.competing_hypotheses(case_id);
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].rank, 1);
    }
}

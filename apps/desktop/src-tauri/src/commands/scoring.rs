use serde::Serialize;
use sentinel_scoring::ScoringEngine;
use sentinel_scoring::scorer::ScoringInput;

#[derive(Debug, Clone, Serialize)]
pub struct ScoreResultDto {
    pub finding_id: String,
    pub severity: u8,
    pub confidence: f32,
    pub risk_score: f32,
    pub false_positive_probability: f32,
    pub explanation: Vec<ExplanationDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExplanationDto {
    pub step: String,
    pub evidence: String,
    pub contribution: f32,
}

#[tauri::command]
pub fn compute_risk_score(
    event_severity: u8,
    rule_confidence: f32,
    asset_criticality: u8,
    baseline_deviation: f32,
    evidence_count: u32,
) -> Result<ScoreResultDto, String> {
    let engine = ScoringEngine::new();
    let input = ScoringInput {
        event_severity,
        rule_confidence,
        asset_criticality,
        baseline_deviation,
        evidence_count,
    };
    let result = engine.compute_risk_score(&input);
    Ok(ScoreResultDto {
        finding_id: result.finding_id.to_string(),
        severity: result.severity,
        confidence: result.confidence,
        risk_score: result.risk_score,
        false_positive_probability: result.false_positive_probability,
        explanation: result
            .explanation_chain
            .iter()
            .map(|e| ExplanationDto {
                step: e.step.clone(),
                evidence: e.evidence.clone(),
                contribution: e.contribution,
            })
            .collect(),
    })
}

#[tauri::command]
pub fn get_scoring_weights() -> Result<serde_json::Value, String> {
    let weights = sentinel_scoring::scorer::ScoringWeights::default();
    serde_json::to_value(&weights).map_err(|e| e.to_string())
}

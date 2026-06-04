//! Attack prediction — predicts the next likely attacker move based on observed TTPs.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Observed attack stage in the kill chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum AttackStage {
    /// Initial reconnaissance.
    Reconnaissance,
    /// Weaponization.
    Weaponization,
    /// Delivery of payload.
    Delivery,
    /// Exploitation of vulnerability.
    Exploitation,
    /// Installation of malware.
    Installation,
    /// Command and control.
    CommandAndControl,
    /// Actions on objectives.
    ActionsOnObjectives,
    /// Lateral movement.
    LateralMovement,
    /// Data exfiltration.
    Exfiltration,
    /// Impact/destruction.
    Impact,
}

/// Prediction of next attack stage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPrediction {
    /// Current stage.
    pub current_stage: AttackStage,
    /// Predicted next stages with probabilities.
    pub next_stages: Vec<(AttackStage, f64)>,
    /// Recommended defensive actions.
    pub defensive_actions: Vec<String>,
    /// Estimated time until next stage (seconds).
    pub estimated_time_secs: Option<u64>,
    /// Confidence in prediction.
    pub confidence: f64,
}

/// Markov chain-based attack predictor.
pub struct AttackPredictor {
    /// Transition probabilities: from_stage → (to_stage, probability).
    transitions: HashMap<AttackStage, Vec<(AttackStage, f64)>>,
    /// Defensive playbooks per stage.
    playbooks: HashMap<AttackStage, Vec<String>>,
}

impl AttackPredictor {
    /// Create a predictor with built-in kill chain knowledge.
    pub fn new() -> Self {
        let mut transitions = HashMap::new();
        let mut playbooks = HashMap::new();

        // Kill chain transition probabilities (based on MITRE ATT&CK patterns)
        transitions.insert(AttackStage::Reconnaissance, vec![
            (AttackStage::Weaponization, 0.4), (AttackStage::Delivery, 0.3),
            (AttackStage::Exploitation, 0.2), (AttackStage::LateralMovement, 0.1),
        ]);
        transitions.insert(AttackStage::Delivery, vec![
            (AttackStage::Exploitation, 0.6), (AttackStage::Installation, 0.3),
            (AttackStage::CommandAndControl, 0.1),
        ]);
        transitions.insert(AttackStage::Exploitation, vec![
            (AttackStage::Installation, 0.5), (AttackStage::CommandAndControl, 0.3),
            (AttackStage::LateralMovement, 0.2),
        ]);
        transitions.insert(AttackStage::Installation, vec![
            (AttackStage::CommandAndControl, 0.6), (AttackStage::LateralMovement, 0.3),
            (AttackStage::ActionsOnObjectives, 0.1),
        ]);
        transitions.insert(AttackStage::CommandAndControl, vec![
            (AttackStage::LateralMovement, 0.4), (AttackStage::ActionsOnObjectives, 0.3),
            (AttackStage::Exfiltration, 0.2), (AttackStage::Impact, 0.1),
        ]);
        transitions.insert(AttackStage::LateralMovement, vec![
            (AttackStage::Exploitation, 0.3), (AttackStage::ActionsOnObjectives, 0.3),
            (AttackStage::Exfiltration, 0.2), (AttackStage::Impact, 0.2),
        ]);
        transitions.insert(AttackStage::ActionsOnObjectives, vec![
            (AttackStage::Exfiltration, 0.5), (AttackStage::Impact, 0.3),
            (AttackStage::LateralMovement, 0.2),
        ]);

        // Defensive playbooks
        playbooks.insert(AttackStage::Reconnaissance, vec![
            "Deploy additional honeypots on probed network segments".into(),
            "Enable enhanced logging on targeted systems".into(),
            "Block source IPs at perimeter firewall".into(),
        ]);
        playbooks.insert(AttackStage::Exploitation, vec![
            "Isolate vulnerable systems immediately".into(),
            "Deploy virtual patches for targeted vulnerabilities".into(),
            "Capture memory dump of exploited system".into(),
        ]);
        playbooks.insert(AttackStage::Installation, vec![
            "Quarantine identified malware samples".into(),
            "Scan all systems for IOCs from installed malware".into(),
            "Block C2 domains/IPs at DNS and firewall".into(),
        ]);
        playbooks.insert(AttackStage::CommandAndControl, vec![
            "Sinkhole C2 domains".into(),
            "Block all communication to C2 infrastructure".into(),
            "Deploy network monitoring on C2 channels".into(),
        ]);
        playbooks.insert(AttackStage::LateralMovement, vec![
            "Segment network to prevent further movement".into(),
            "Reset credentials for compromised accounts".into(),
            "Deploy canary tokens in likely target paths".into(),
        ]);
        playbooks.insert(AttackStage::Exfiltration, vec![
            "Block outbound data transfers to suspicious destinations".into(),
            "Enable DLP monitoring on all egress points".into(),
            "Preserve evidence of exfiltrated data".into(),
        ]);
        playbooks.insert(AttackStage::Impact, vec![
            "ACTIVATE INCIDENT RESPONSE PLAN IMMEDIATELY".into(),
            "Isolate ALL affected systems from network".into(),
            "Begin forensic evidence preservation".into(),
            "Notify executive leadership and legal team".into(),
        ]);

        Self { transitions, playbooks }
    }

    /// Predict the next attack stage.
    pub fn predict(&self, current_stage: &AttackStage) -> AttackPrediction {
        let next_stages = self.transitions.get(current_stage)
            .cloned()
            .unwrap_or_default();

        let defensive_actions = next_stages.iter()
            .filter_map(|(stage, _)| self.playbooks.get(stage))
            .flat_map(|actions| actions.iter().cloned())
            .collect::<Vec<_>>();

        let confidence = if next_stages.is_empty() { 0.0 } else { 0.7 };

        AttackPrediction {
            current_stage: current_stage.clone(),
            next_stages,
            defensive_actions,
            estimated_time_secs: Some(300), // 5 min default estimate
            confidence,
        }
    }

    /// Predict the full attack path from the current stage.
    pub fn predict_path(&self, current_stage: &AttackStage, depth: usize) -> Vec<AttackStage> {
        let mut path = vec![current_stage.clone()];
        let mut stage = current_stage.clone();

        for _ in 0..depth {
            if let Some(transitions) = self.transitions.get(&stage) {
                if let Some((next, _)) = transitions.iter().max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal)) {
                    path.push(next.clone());
                    stage = next.clone();
                } else { break; }
            } else { break; }
        }
        path
    }
}

impl Default for AttackPredictor {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_predict_from_recon() {
        let predictor = AttackPredictor::new();
        let prediction = predictor.predict(&AttackStage::Reconnaissance);
        assert!(!prediction.next_stages.is_empty());
        assert!(prediction.confidence > 0.0);
    }

    #[test]
    fn test_predict_from_c2() {
        let predictor = AttackPredictor::new();
        let prediction = predictor.predict(&AttackStage::CommandAndControl);
        assert!(prediction.next_stages.iter().any(|(s, _)| *s == AttackStage::LateralMovement));
    }

    #[test]
    fn test_predict_path() {
        let predictor = AttackPredictor::new();
        let path = predictor.predict_path(&AttackStage::Reconnaissance, 5);
        assert!(path.len() >= 2);
        assert_eq!(path[0], AttackStage::Reconnaissance);
    }

    #[test]
    fn test_defensive_actions() {
        let predictor = AttackPredictor::new();
        let prediction = predictor.predict(&AttackStage::LateralMovement);
        assert!(!prediction.defensive_actions.is_empty());
    }
}

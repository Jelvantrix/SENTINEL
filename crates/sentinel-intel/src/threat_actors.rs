//! Threat actor profile library — defensive behavioral pattern matching.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatActorProfile {
    pub name: String,
    pub aliases: Vec<String>,
    pub description: String,
    pub known_ttps: Vec<String>,
    pub known_tools: Vec<String>,
    pub target_sectors: Vec<String>,
    pub behavioral_signatures: Vec<BehavioralSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralSignature {
    pub description: String,
    pub event_patterns: Vec<String>,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorPatternMatch {
    pub actor_name: String,
    pub matched_signatures: Vec<String>,
    pub confidence: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefensiveGuidance {
    pub actor_name: String,
    pub recommendations: Vec<String>,
    pub detection_priorities: Vec<String>,
    pub hardening_actions: Vec<String>,
}

pub struct ThreatActorLibrary {
    actors: Vec<ThreatActorProfile>,
}

impl ThreatActorLibrary {
    pub fn new() -> Self { Self { actors: Vec::new() } }

    pub fn load_builtin(&mut self) {
        self.actors.push(ThreatActorProfile {
            name: "Ransomware Operator (Generic)".to_string(),
            aliases: Vec::new(),
            description: "Generic ransomware deployment behavioral pattern".to_string(),
            known_ttps: vec!["T1486".into(), "T1490".into(), "T1078".into(), "T1021.002".into()],
            known_tools: vec!["vssadmin".into(), "bcdedit".into(), "wbadmin".into()],
            target_sectors: vec!["any".into()],
            behavioral_signatures: vec![
                BehavioralSignature {
                    description: "Shadow copy deletion".to_string(),
                    event_patterns: vec!["vssadmin delete shadows".into()],
                    weight: 0.4,
                },
                BehavioralSignature {
                    description: "Mass file encryption".to_string(),
                    event_patterns: vec!["high entropy file writes".into()],
                    weight: 0.4,
                },
            ],
        });
    }

    pub fn get_defensive_guidance(&self, actor_name: &str) -> Option<DefensiveGuidance> {
        self.actors.iter().find(|a| a.name == actor_name).map(|actor| {
            DefensiveGuidance {
                actor_name: actor.name.clone(),
                recommendations: vec![
                    "Maintain offline backups".to_string(),
                    "Restrict administrative access".to_string(),
                    "Monitor for shadow copy deletion".to_string(),
                ],
                detection_priorities: actor.known_ttps.clone(),
                hardening_actions: vec!["Enable volume shadow copy protection".to_string()],
            }
        })
    }

    pub fn actor_count(&self) -> usize { self.actors.len() }
}

impl Default for ThreatActorLibrary {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_builtin() {
        let mut lib = ThreatActorLibrary::new();
        lib.load_builtin();
        assert!(lib.actor_count() > 0);
    }

    #[test]
    fn test_defensive_guidance() {
        let mut lib = ThreatActorLibrary::new();
        lib.load_builtin();
        let guidance = lib.get_defensive_guidance("Ransomware Operator (Generic)");
        assert!(guidance.is_some());
    }
}

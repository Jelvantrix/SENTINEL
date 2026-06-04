//! TTP chain library — multi-step attack behavioral pattern matching.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sentinel_events::NormalizedEvent;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TtpChain {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub phases: Vec<ChainPhase>,
    pub severity: ChainSeverity,
    pub mitre_techniques: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainPhase {
    pub phase_name: String,
    pub event_pattern: EventPattern,
    pub max_delay_seconds: i64,
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventPattern {
    pub event_type: Option<String>,
    pub process_name: Option<String>,
    pub command_contains: Vec<String>,
    pub network_dst: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChainSeverity { Critical, High, Medium, Low }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainMatch {
    pub chain: TtpChain,
    pub matched_phases: Vec<(usize, Uuid)>,
    pub completeness: f64,
    pub confidence: f64,
    pub first_event_time: DateTime<Utc>,
    pub last_event_time: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialChainMatch {
    pub chain_name: String,
    pub matched_count: usize,
    pub total_phases: usize,
    pub completeness: f64,
    pub missing_phases: Vec<String>,
}

pub struct TtpChainLibrary {
    chains: Vec<TtpChain>,
}

impl TtpChainLibrary {
    pub fn new() -> Self { Self { chains: Vec::new() } }

    /// Load built-in attack chains.
    pub fn load_builtin_chains(&mut self) {
        self.chains.push(TtpChain {
            id: Uuid::new_v4(),
            name: "Spearphish to C2".to_string(),
            description: "Spearphishing attachment → macro execution → PowerShell download → C2 beacon".to_string(),
            phases: vec![
                ChainPhase {
                    phase_name: "Spearphishing Delivery".to_string(),
                    event_pattern: EventPattern {
                        event_type: Some("file.create".to_string()),
                        process_name: Some("OUTLOOK.EXE".to_string()),
                        command_contains: Vec::new(), network_dst: None,
                    },
                    max_delay_seconds: 300, required: true,
                },
                ChainPhase {
                    phase_name: "Macro Execution".to_string(),
                    event_pattern: EventPattern {
                        event_type: Some("process.start".to_string()),
                        process_name: None,
                        command_contains: vec!["WINWORD".to_string(), "EXCEL".to_string()],
                        network_dst: None,
                    },
                    max_delay_seconds: 60, required: true,
                },
                ChainPhase {
                    phase_name: "PowerShell Download".to_string(),
                    event_pattern: EventPattern {
                        event_type: Some("process.start".to_string()),
                        process_name: Some("powershell.exe".to_string()),
                        command_contains: vec!["-enc".to_string(), "IEX".to_string(), "downloadstring".to_string()],
                        network_dst: None,
                    },
                    max_delay_seconds: 120, required: true,
                },
                ChainPhase {
                    phase_name: "C2 Beacon".to_string(),
                    event_pattern: EventPattern {
                        event_type: Some("network.connect".to_string()),
                        process_name: None,
                        command_contains: Vec::new(),
                        network_dst: None,
                    },
                    max_delay_seconds: 600, required: false,
                },
            ],
            severity: ChainSeverity::Critical,
            mitre_techniques: vec!["T1566.001".into(), "T1204".into(), "T1059.001".into(), "T1071".into()],
        });

        self.chains.push(TtpChain {
            id: Uuid::new_v4(),
            name: "Ransomware Deployment".to_string(),
            description: "Shadow copy deletion → backup disable → mass encryption".to_string(),
            phases: vec![
                ChainPhase {
                    phase_name: "Shadow Copy Deletion".to_string(),
                    event_pattern: EventPattern {
                        event_type: Some("process.start".to_string()),
                        process_name: None,
                        command_contains: vec!["vssadmin".to_string(), "delete".to_string(), "shadows".to_string()],
                        network_dst: None,
                    },
                    max_delay_seconds: 300, required: true,
                },
                ChainPhase {
                    phase_name: "Recovery Disable".to_string(),
                    event_pattern: EventPattern {
                        event_type: Some("process.start".to_string()),
                        process_name: None,
                        command_contains: vec!["bcdedit".to_string(), "recoveryenabled".to_string()],
                        network_dst: None,
                    },
                    max_delay_seconds: 60, required: false,
                },
                ChainPhase {
                    phase_name: "Mass File Encryption".to_string(),
                    event_pattern: EventPattern {
                        event_type: Some("file.modify".to_string()),
                        process_name: None,
                        command_contains: Vec::new(),
                        network_dst: None,
                    },
                    max_delay_seconds: 3600, required: true,
                },
            ],
            severity: ChainSeverity::Critical,
            mitre_techniques: vec!["T1490".into(), "T1486".into()],
        });
    }

    /// Check events against all chains for partial matches.
    pub fn partial_matches(&self, events: &[NormalizedEvent]) -> Vec<PartialChainMatch> {
        self.chains.iter().filter_map(|chain| {
            let mut matched_count = 0;
            let mut missing = Vec::new();
            for phase in &chain.phases {
                let phase_matched = events.iter().any(|e| matches_pattern(e, &phase.event_pattern));
                if phase_matched { matched_count += 1; }
                else { missing.push(phase.phase_name.clone()); }
            }
            let completeness = matched_count as f64 / chain.phases.len() as f64;
            if completeness > 0.0 && completeness < 1.0 {
                Some(PartialChainMatch {
                    chain_name: chain.name.clone(),
                    matched_count, total_phases: chain.phases.len(),
                    completeness, missing_phases: missing,
                })
            } else { None }
        }).collect()
    }

    pub fn chain_count(&self) -> usize { self.chains.len() }
}

impl Default for TtpChainLibrary {
    fn default() -> Self { Self::new() }
}

fn matches_pattern(event: &NormalizedEvent, pattern: &EventPattern) -> bool {
    if let Some(ref et) = pattern.event_type {
        let type_str = format!("{:?}", event.event_type).to_lowercase();
        if !type_str.contains(&et.to_lowercase()) { return false; }
    }
    if let Some(ref pn) = pattern.process_name {
        if let Some(ref proc) = event.process {
            let name = proc.executable.rsplit('/').next().unwrap_or(&proc.executable);
            if !name.to_lowercase().contains(&pn.to_lowercase()) { return false; }
        } else { return false; }
    }
    if !pattern.command_contains.is_empty() {
        if let Some(ref proc) = event.process {
            let cmd_lower = proc.command_line.to_lowercase();
            if !pattern.command_contains.iter().any(|c| cmd_lower.contains(&c.to_lowercase())) {
                return false;
            }
        } else { return false; }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_builtin_chains() {
        let mut lib = TtpChainLibrary::new();
        lib.load_builtin_chains();
        assert_eq!(lib.chain_count(), 2);
    }
}

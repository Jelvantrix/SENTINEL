use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Incident storyline builder — generates structured narratives
/// from incident data using template-based generation.
pub struct StorylineBuilder;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Storyline {
    pub storyline_id: Uuid,
    pub title: String,
    pub executive_summary: String,
    pub sections: Vec<StorylineSection>,
    pub timeline_summary: String,
    pub impact_assessment: String,
    pub recommendations: Vec<String>,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorylineSection {
    pub heading: String,
    pub content: String,
    pub evidence_refs: Vec<Uuid>,
    pub severity: Option<u8>,
}

/// Input data for storyline generation
#[derive(Debug, Clone)]
pub struct StorylineInput {
    pub case_title: String,
    pub initial_detection: String,
    pub initial_detection_time: DateTime<Utc>,
    pub affected_assets: Vec<String>,
    pub affected_identities: Vec<String>,
    pub attack_phases: Vec<(String, String)>, // (phase_name, description)
    pub key_findings: Vec<String>,
    pub containment_actions: Vec<String>,
    pub impact_description: String,
}

impl StorylineBuilder {
    pub fn new() -> Self {
        Self
    }

    /// Generate a storyline from input data
    pub fn generate(&self, input: &StorylineInput) -> Storyline {
        let executive_summary = format!(
            "On {}, an incident was detected: {}. The incident affected {} asset(s) and {} identity/identities. {}",
            input.initial_detection_time.format("%Y-%m-%d at %H:%M UTC"),
            input.initial_detection,
            input.affected_assets.len(),
            input.affected_identities.len(),
            input.impact_description
        );

        let mut sections = Vec::new();

        // Initial Detection
        sections.push(StorylineSection {
            heading: "Initial Detection".to_string(),
            content: format!(
                "At {}, the following was detected: {}",
                input.initial_detection_time.format("%Y-%m-%d %H:%M:%S UTC"),
                input.initial_detection
            ),
            evidence_refs: Vec::new(),
            severity: None,
        });

        // Affected Assets
        if !input.affected_assets.is_empty() {
            sections.push(StorylineSection {
                heading: "Affected Assets".to_string(),
                content: format!(
                    "The following assets were involved:\n{}",
                    input.affected_assets.iter()
                        .map(|a| format!("- {}", a))
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
                evidence_refs: Vec::new(),
                severity: None,
            });
        }

        // Attack Progression
        for (phase, description) in &input.attack_phases {
            sections.push(StorylineSection {
                heading: format!("Phase: {}", phase),
                content: description.clone(),
                evidence_refs: Vec::new(),
                severity: None,
            });
        }

        // Key Findings
        if !input.key_findings.is_empty() {
            sections.push(StorylineSection {
                heading: "Key Findings".to_string(),
                content: input.key_findings.iter()
                    .map(|f| format!("- {}", f))
                    .collect::<Vec<_>>()
                    .join("\n"),
                evidence_refs: Vec::new(),
                severity: None,
            });
        }

        // Containment Actions
        if !input.containment_actions.is_empty() {
            sections.push(StorylineSection {
                heading: "Containment Actions Taken".to_string(),
                content: input.containment_actions.iter()
                    .enumerate()
                    .map(|(i, a)| format!("{}. {}", i + 1, a))
                    .collect::<Vec<_>>()
                    .join("\n"),
                evidence_refs: Vec::new(),
                severity: None,
            });
        }

        let timeline_summary = format!(
            "Incident timeline: Detection at {} → {} phases identified → {} containment actions taken",
            input.initial_detection_time.format("%H:%M UTC"),
            input.attack_phases.len(),
            input.containment_actions.len()
        );

        Storyline {
            storyline_id: Uuid::new_v4(),
            title: input.case_title.clone(),
            executive_summary,
            sections,
            timeline_summary,
            impact_assessment: input.impact_description.clone(),
            recommendations: Vec::new(),
            generated_at: Utc::now(),
        }
    }

    /// Render storyline to Markdown
    pub fn to_markdown(&self, storyline: &Storyline) -> String {
        let mut md = String::new();
        md.push_str(&format!("# {}\n\n", storyline.title));
        md.push_str(&format!("*Generated: {}*\n\n", storyline.generated_at.format("%Y-%m-%d %H:%M UTC")));
        md.push_str("## Executive Summary\n\n");
        md.push_str(&format!("{}\n\n", storyline.executive_summary));

        for section in &storyline.sections {
            md.push_str(&format!("## {}\n\n", section.heading));
            md.push_str(&format!("{}\n\n", section.content));
        }

        if !storyline.recommendations.is_empty() {
            md.push_str("## Recommendations\n\n");
            for rec in &storyline.recommendations {
                md.push_str(&format!("- {}\n", rec));
            }
            md.push('\n');
        }

        md.push_str("## Impact Assessment\n\n");
        md.push_str(&format!("{}\n", storyline.impact_assessment));

        md
    }
}

impl Default for StorylineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_storyline_generation() {
        let builder = StorylineBuilder::new();

        let input = StorylineInput {
            case_title: "Suspicious PowerShell Activity".to_string(),
            initial_detection: "PowerShell spawned by Word.exe on DC01".to_string(),
            initial_detection_time: Utc::now(),
            affected_assets: vec!["DC01".to_string(), "WS-005".to_string()],
            affected_identities: vec!["admin".to_string()],
            attack_phases: vec![
                ("Execution".to_string(), "PowerShell launched from macro".to_string()),
                ("Discovery".to_string(), "Network enumeration observed".to_string()),
            ],
            key_findings: vec!["Encoded PowerShell command detected".to_string()],
            containment_actions: vec!["Network isolated DC01".to_string()],
            impact_description: "Potential credential theft".to_string(),
        };

        let storyline = builder.generate(&input);
        assert_eq!(storyline.title, "Suspicious PowerShell Activity");
        assert!(!storyline.sections.is_empty());

        let md = builder.to_markdown(&storyline);
        assert!(md.contains("# Suspicious PowerShell Activity"));
        assert!(md.contains("DC01"));
    }
}

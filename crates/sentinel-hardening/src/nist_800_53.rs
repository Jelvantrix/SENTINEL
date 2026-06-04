//! NIST 800-53 control mapping.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NistControl {
    pub id: String,
    pub family: String,
    pub title: String,
    pub status: ControlStatus,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus { Implemented, Partial, NotImplemented, NotApplicable }

pub struct NistMapper {
    controls: Vec<NistControl>,
}

impl NistMapper {
    pub fn new() -> Self { Self { controls: Vec::new() } }

    pub fn load_controls(&mut self) {
        let families = vec![
            ("AC-1", "Access Control", "Access Control Policy and Procedures"),
            ("AC-2", "Access Control", "Account Management"),
            ("AU-1", "Audit", "Audit and Accountability Policy"),
            ("AU-2", "Audit", "Audit Events"),
            ("AU-3", "Audit", "Content of Audit Records"),
            ("CM-1", "Configuration", "Configuration Management Policy"),
            ("IA-1", "Identification", "Identification and Authentication Policy"),
            ("IA-2", "Identification", "Identification and Authentication (Org Users)"),
            ("IR-1", "Incident Response", "Incident Response Policy"),
            ("SI-1", "System Integrity", "System and Information Integrity Policy"),
            ("SI-3", "System Integrity", "Malicious Code Protection"),
            ("SI-4", "System Integrity", "Information System Monitoring"),
        ];
        for (id, family, title) in families {
            self.controls.push(NistControl {
                id: id.to_string(), family: family.to_string(),
                title: title.to_string(), status: ControlStatus::NotImplemented,
                evidence: Vec::new(),
            });
        }
    }

    pub fn control_count(&self) -> usize { self.controls.len() }

    pub fn gap_report(&self) -> Vec<&NistControl> {
        self.controls.iter().filter(|c| c.status == ControlStatus::NotImplemented).collect()
    }
}

impl Default for NistMapper {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nist_mapper() {
        let mut mapper = NistMapper::new();
        mapper.load_controls();
        assert!(mapper.control_count() >= 10);
        assert!(!mapper.gap_report().is_empty());
    }
}

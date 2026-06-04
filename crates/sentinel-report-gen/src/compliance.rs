//! Compliance mapping — PCI-DSS, HIPAA, SOC2, ISO 27001.

use serde::{Deserialize, Serialize};

/// Compliance framework.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ComplianceFramework { PciDss, Hipaa, Soc2, Iso27001, Nist80053, Gdpr }

/// Compliance mapping.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceMapping {
    /// Framework.
    pub framework: ComplianceFramework,
    /// Control ID.
    pub control_id: String,
    /// Control description.
    pub description: String,
    /// Finding maps to this control.
    pub finding_category: String,
}

/// Map vulnerability categories to compliance controls.
pub fn compliance_mappings() -> Vec<ComplianceMapping> {
    vec![
        // PCI-DSS
        ComplianceMapping { framework: ComplianceFramework::PciDss, control_id: "6.5.1".into(), description: "Injection flaws".into(), finding_category: "SQLi".into() },
        ComplianceMapping { framework: ComplianceFramework::PciDss, control_id: "6.5.7".into(), description: "Cross-site scripting".into(), finding_category: "XSS".into() },
        ComplianceMapping { framework: ComplianceFramework::PciDss, control_id: "2.1".into(), description: "Change default passwords".into(), finding_category: "DefaultCredentials".into() },
        ComplianceMapping { framework: ComplianceFramework::PciDss, control_id: "8.2.3".into(), description: "Minimum password length".into(), finding_category: "WeakPassword".into() },
        // HIPAA
        ComplianceMapping { framework: ComplianceFramework::Hipaa, control_id: "164.312(a)".into(), description: "Access control".into(), finding_category: "BrokenAccessControl".into() },
        ComplianceMapping { framework: ComplianceFramework::Hipaa, control_id: "164.312(e)".into(), description: "Transmission security".into(), finding_category: "MissingEncryption".into() },
        // SOC2
        ComplianceMapping { framework: ComplianceFramework::Soc2, control_id: "CC6.1".into(), description: "Logical access".into(), finding_category: "AuthBypass".into() },
        ComplianceMapping { framework: ComplianceFramework::Soc2, control_id: "CC6.6".into(), description: "System boundaries".into(), finding_category: "SSRF".into() },
        // ISO 27001
        ComplianceMapping { framework: ComplianceFramework::Iso27001, control_id: "A.14.2.5".into(), description: "Secure system engineering".into(), finding_category: "InsecureDesign".into() },
        ComplianceMapping { framework: ComplianceFramework::Iso27001, control_id: "A.10.1.1".into(), description: "Cryptographic controls".into(), finding_category: "WeakCrypto".into() },
    ]
}

/// Get compliance controls for a finding category.
pub fn controls_for_finding(category: &str) -> Vec<ComplianceMapping> {
    compliance_mappings().into_iter().filter(|m| m.finding_category == category).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compliance_mappings() {
        assert!(compliance_mappings().len() >= 8);
    }

    #[test]
    fn test_sqli_compliance() {
        let controls = controls_for_finding("SQLi");
        assert!(!controls.is_empty());
        assert!(controls.iter().any(|c| c.framework == ComplianceFramework::PciDss));
    }
}

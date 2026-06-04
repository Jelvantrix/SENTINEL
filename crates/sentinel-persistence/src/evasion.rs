//! AV/EDR evasion techniques — for authorized red team testing.

use serde::{Deserialize, Serialize};

/// Evasion technique.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvasionTechnique {
    /// Name.
    pub name: String,
    /// Category.
    pub category: EvasionCategory,
    /// MITRE technique.
    pub mitre_id: String,
    /// Description.
    pub description: String,
    /// Effectiveness against modern EDR (1-10).
    pub effectiveness: u8,
}

/// Evasion categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EvasionCategory {
    /// Signature evasion.
    SignatureEvasion,
    /// Behavioral evasion.
    BehavioralEvasion,
    /// Memory evasion.
    MemoryEvasion,
    /// Network evasion.
    NetworkEvasion,
    /// Living off the land.
    LotL,
}

/// AV/EDR evasion catalog.
pub fn evasion_catalog() -> Vec<EvasionTechnique> {
    vec![
        EvasionTechnique { name: "AMSI Bypass".into(), category: EvasionCategory::SignatureEvasion, mitre_id: "T1562.001".into(), description: "Patch AMSI to prevent script scanning".into(), effectiveness: 7 },
        EvasionTechnique { name: "ETW Patching".into(), category: EvasionCategory::BehavioralEvasion, mitre_id: "T1562.006".into(), description: "Disable ETW tracing to blind EDR".into(), effectiveness: 8 },
        EvasionTechnique { name: "Direct Syscalls".into(), category: EvasionCategory::MemoryEvasion, mitre_id: "T1106".into(), description: "Bypass ntdll hooks using direct syscalls".into(), effectiveness: 9 },
        EvasionTechnique { name: "Process Hollowing".into(), category: EvasionCategory::MemoryEvasion, mitre_id: "T1055.012".into(), description: "Replace legitimate process memory".into(), effectiveness: 6 },
        EvasionTechnique { name: "Timestomping".into(), category: EvasionCategory::SignatureEvasion, mitre_id: "T1070.006".into(), description: "Modify file timestamps to blend in".into(), effectiveness: 5 },
        EvasionTechnique { name: "Obfuscation".into(), category: EvasionCategory::SignatureEvasion, mitre_id: "T1027".into(), description: "Encode/encrypt payloads".into(), effectiveness: 6 },
        EvasionTechnique { name: "LOLBin execution".into(), category: EvasionCategory::LotL, mitre_id: "T1218".into(), description: "Use signed OS binaries for execution".into(), effectiveness: 7 },
        EvasionTechnique { name: "Sleep obfuscation".into(), category: EvasionCategory::BehavioralEvasion, mitre_id: "T1497.003".into(), description: "Encrypt payload during sleep to evade memory scans".into(), effectiveness: 8 },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evasion_catalog() {
        assert!(evasion_catalog().len() >= 7);
    }

    #[test]
    fn test_lotl() {
        assert!(evasion_catalog().iter().any(|e| e.category == EvasionCategory::LotL));
    }
}

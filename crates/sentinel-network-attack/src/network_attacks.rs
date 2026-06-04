//! Network attack techniques for authorized penetration testing.

use serde::{Deserialize, Serialize};

/// Network attack technique.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAttack {
    /// Attack name.
    pub name: String,
    /// Category.
    pub category: AttackCategory,
    /// Description.
    pub description: String,
    /// Impact.
    pub impact: String,
    /// MITRE technique.
    pub mitre_technique: String,
    /// Detection difficulty (1-10).
    pub detection_difficulty: u8,
    /// Countermeasure.
    pub countermeasure: String,
}

/// Attack categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AttackCategory {
    /// Man-in-the-Middle.
    Mitm,
    /// Spoofing.
    Spoofing,
    /// Denial of Service.
    Dos,
    /// Sniffing.
    Sniffing,
    /// Routing.
    Routing,
    /// Protocol abuse.
    ProtocolAbuse,
}

/// Comprehensive network attack catalog.
pub fn attack_catalog() -> Vec<NetworkAttack> {
    vec![
        NetworkAttack { name: "ARP Spoofing".into(), category: AttackCategory::Mitm, description: "Poison ARP cache to intercept traffic".into(), impact: "Full traffic interception on local network".into(), mitre_technique: "T1557.002".into(), detection_difficulty: 3, countermeasure: "Dynamic ARP Inspection, static ARP entries".into() },
        NetworkAttack { name: "DNS Poisoning".into(), category: AttackCategory::Spoofing, description: "Inject false DNS responses".into(), impact: "Redirect traffic to attacker-controlled servers".into(), mitre_technique: "T1557.001".into(), detection_difficulty: 5, countermeasure: "DNSSEC, DNS over HTTPS".into() },
        NetworkAttack { name: "VLAN Hopping".into(), category: AttackCategory::ProtocolAbuse, description: "Escape VLAN segmentation via double tagging".into(), impact: "Access to other VLANs".into(), mitre_technique: "T1599".into(), detection_difficulty: 7, countermeasure: "Disable DTP, configure native VLAN".into() },
        NetworkAttack { name: "DHCP Starvation".into(), category: AttackCategory::Dos, description: "Exhaust DHCP pool with fake requests".into(), impact: "New clients can't get IP addresses".into(), mitre_technique: "T1498".into(), detection_difficulty: 4, countermeasure: "DHCP snooping, port security".into() },
        NetworkAttack { name: "STP Manipulation".into(), category: AttackCategory::ProtocolAbuse, description: "Become root bridge to intercept traffic".into(), impact: "Network traffic rerouting".into(), mitre_technique: "T1557".into(), detection_difficulty: 6, countermeasure: "BPDU Guard, Root Guard".into() },
        NetworkAttack { name: "LLMNR/NBT-NS Poisoning".into(), category: AttackCategory::Spoofing, description: "Respond to broadcast name resolution".into(), impact: "Credential capture via NTLM relay".into(), mitre_technique: "T1557.001".into(), detection_difficulty: 4, countermeasure: "Disable LLMNR and NBT-NS via GPO".into() },
        NetworkAttack { name: "IPv6 Router Advertisement".into(), category: AttackCategory::Mitm, description: "Send rogue RA to become default gateway".into(), impact: "MITM via IPv6".into(), mitre_technique: "T1557".into(), detection_difficulty: 6, countermeasure: "RA Guard, disable IPv6 if unused".into() },
        NetworkAttack { name: "BGP Hijacking".into(), category: AttackCategory::Routing, description: "Announce false BGP routes".into(), impact: "Large-scale traffic rerouting".into(), mitre_technique: "T1557".into(), detection_difficulty: 8, countermeasure: "RPKI, BGP monitoring".into() },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attack_catalog() {
        let attacks = attack_catalog();
        assert!(attacks.len() >= 8);
        assert!(attacks.iter().any(|a| a.category == AttackCategory::Mitm));
    }

    #[test]
    fn test_all_have_countermeasures() {
        for attack in attack_catalog() {
            assert!(!attack.countermeasure.is_empty());
        }
    }
}

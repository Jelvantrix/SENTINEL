//! Wireless security assessment — WPA/WPA2/WPA3 analysis, rogue AP detection.

use serde::{Deserialize, Serialize};

/// Wireless network finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WirelessFinding {
    /// SSID.
    pub ssid: String,
    /// BSSID.
    pub bssid: String,
    /// Security protocol.
    pub security: WirelessSecurity,
    /// Vulnerabilities found.
    pub vulnerabilities: Vec<String>,
    /// Risk level.
    pub risk: u8,
}

/// Wireless security protocols.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WirelessSecurity { Open, Wep, WpaPersonal, WpaEnterprise, Wpa2Personal, Wpa2Enterprise, Wpa3, Unknown }

/// Assess wireless security.
pub fn assess_wireless(security: &WirelessSecurity) -> Vec<(&'static str, u8)> {
    match security {
        WirelessSecurity::Open => vec![("No encryption — all traffic visible", 10), ("No authentication — anyone can connect", 10)],
        WirelessSecurity::Wep => vec![("WEP crackable in minutes (RC4 weakness)", 10), ("Should never be used", 10)],
        WirelessSecurity::WpaPersonal => vec![("WPA-PSK vulnerable to dictionary attacks", 7), ("TKIP has known weaknesses", 6)],
        WirelessSecurity::Wpa2Personal => vec![("Vulnerable to KRACK attack (CVE-2017-13077)", 5), ("PSK brute-forceable with weak passwords", 6)],
        WirelessSecurity::Wpa2Enterprise => vec![("Requires proper certificate validation", 3)],
        WirelessSecurity::Wpa3 => vec![("Dragonblood vulnerabilities in early implementations", 2)],
        _ => vec![("Unknown security — assess manually", 5)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_open_wifi_risk() {
        let findings = assess_wireless(&WirelessSecurity::Open);
        assert!(findings.iter().all(|(_, r)| *r >= 9));
    }

    #[test]
    fn test_wpa3_low_risk() {
        let findings = assess_wireless(&WirelessSecurity::Wpa3);
        assert!(findings.iter().all(|(_, r)| *r <= 3));
    }
}

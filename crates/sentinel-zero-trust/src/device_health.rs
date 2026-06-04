//! Device health verification — check endpoint security posture before granting access.

use serde::{Deserialize, Serialize};

/// Device health check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceHealth {
    /// Device ID.
    pub device_id: String,
    /// OS is up to date.
    pub os_updated: bool,
    /// Antivirus is active.
    pub av_active: bool,
    /// Firewall is enabled.
    pub firewall_enabled: bool,
    /// Disk encryption is enabled.
    pub disk_encrypted: bool,
    /// Screen lock is enabled.
    pub screen_lock: bool,
    /// Device is jailbroken/rooted.
    pub is_compromised: bool,
    /// Overall health score (0-100).
    pub health_score: u32,
}

/// Calculate device health score.
pub fn calculate_health(device: &DeviceHealth) -> u32 {
    let mut score: u32 = 0;
    if device.os_updated { score += 20; }
    if device.av_active { score += 20; }
    if device.firewall_enabled { score += 20; }
    if device.disk_encrypted { score += 20; }
    if device.screen_lock { score += 10; }
    if device.is_compromised { score = score.saturating_sub(50); }
    if !device.is_compromised { score += 10; }
    score.min(100)
}

/// Minimum health requirements.
pub fn meets_minimum_requirements(device: &DeviceHealth) -> bool {
    device.os_updated && device.av_active && device.firewall_enabled && !device.is_compromised
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_healthy_device() {
        let device = DeviceHealth {
            device_id: "dev1".into(), os_updated: true, av_active: true,
            firewall_enabled: true, disk_encrypted: true, screen_lock: true,
            is_compromised: false, health_score: 0,
        };
        assert_eq!(calculate_health(&device), 100);
        assert!(meets_minimum_requirements(&device));
    }

    #[test]
    fn test_compromised_device() {
        let device = DeviceHealth {
            device_id: "dev2".into(), os_updated: true, av_active: true,
            firewall_enabled: true, disk_encrypted: false, screen_lock: false,
            is_compromised: true, health_score: 0,
        };
        assert!(!meets_minimum_requirements(&device));
    }
}

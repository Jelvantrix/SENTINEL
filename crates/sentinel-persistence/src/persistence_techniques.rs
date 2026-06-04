//! Persistence mechanism catalog — 30+ techniques for red team simulation.

use serde::{Deserialize, Serialize};

/// Persistence technique.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceTechnique {
    /// Name.
    pub name: String,
    /// Platform.
    pub platform: String,
    /// MITRE ATT&CK ID.
    pub mitre_id: String,
    /// Description.
    pub description: String,
    /// Detection method.
    pub detection: String,
    /// Stealth rating (1-10).
    pub stealth: u8,
}

/// Full persistence catalog.
pub fn persistence_catalog() -> Vec<PersistenceTechnique> {
    vec![
        // Linux
        PersistenceTechnique { name: "Crontab".into(), platform: "Linux".into(), mitre_id: "T1053.003".into(), description: "Add cron job for periodic execution".into(), detection: "Monitor /var/spool/cron and /etc/cron*".into(), stealth: 4 },
        PersistenceTechnique { name: "Systemd service".into(), platform: "Linux".into(), mitre_id: "T1543.002".into(), description: "Create systemd service unit".into(), detection: "Monitor /etc/systemd/system and systemctl".into(), stealth: 5 },
        PersistenceTechnique { name: ".bashrc/.profile".into(), platform: "Linux".into(), mitre_id: "T1546.004".into(), description: "Add commands to shell init files".into(), detection: "Monitor shell profile modifications".into(), stealth: 6 },
        PersistenceTechnique { name: "SSH authorized_keys".into(), platform: "Linux".into(), mitre_id: "T1098.004".into(), description: "Add SSH public key".into(), detection: "Monitor ~/.ssh/authorized_keys".into(), stealth: 5 },
        PersistenceTechnique { name: "LD_PRELOAD".into(), platform: "Linux".into(), mitre_id: "T1574.006".into(), description: "Hijack shared library loading".into(), detection: "Monitor /etc/ld.so.preload".into(), stealth: 8 },
        PersistenceTechnique { name: "init.d script".into(), platform: "Linux".into(), mitre_id: "T1037.004".into(), description: "Add init script".into(), detection: "Monitor /etc/init.d changes".into(), stealth: 4 },
        PersistenceTechnique { name: "Kernel module".into(), platform: "Linux".into(), mitre_id: "T1547.006".into(), description: "Load malicious kernel module".into(), detection: "Monitor insmod/modprobe, check lsmod".into(), stealth: 9 },
        PersistenceTechnique { name: "PAM backdoor".into(), platform: "Linux".into(), mitre_id: "T1556.003".into(), description: "Modify PAM config for auth bypass".into(), detection: "Monitor /etc/pam.d changes".into(), stealth: 9 },
        PersistenceTechnique { name: "MOTD script".into(), platform: "Linux".into(), mitre_id: "T1037".into(), description: "Execute via /etc/update-motd.d".into(), detection: "Monitor MOTD scripts".into(), stealth: 7 },
        PersistenceTechnique { name: "Udev rule".into(), platform: "Linux".into(), mitre_id: "T1546".into(), description: "Trigger execution on device events".into(), detection: "Monitor /etc/udev/rules.d".into(), stealth: 8 },
        // Windows
        PersistenceTechnique { name: "Registry Run keys".into(), platform: "Windows".into(), mitre_id: "T1547.001".into(), description: "Add to HKCU/HKLM Run keys".into(), detection: "Monitor registry Run/RunOnce keys".into(), stealth: 3 },
        PersistenceTechnique { name: "Scheduled Task".into(), platform: "Windows".into(), mitre_id: "T1053.005".into(), description: "Create scheduled task".into(), detection: "Monitor schtasks and Task Scheduler".into(), stealth: 4 },
        PersistenceTechnique { name: "WMI Event Subscription".into(), platform: "Windows".into(), mitre_id: "T1546.003".into(), description: "WMI event-triggered execution".into(), detection: "Monitor WMI subscriptions".into(), stealth: 8 },
        PersistenceTechnique { name: "DLL Search Order Hijack".into(), platform: "Windows".into(), mitre_id: "T1574.001".into(), description: "Place DLL in application directory".into(), detection: "Monitor DLL loads from unusual paths".into(), stealth: 7 },
        PersistenceTechnique { name: "COM Object Hijack".into(), platform: "Windows".into(), mitre_id: "T1546.015".into(), description: "Modify COM object registration".into(), detection: "Monitor CLSID registry changes".into(), stealth: 8 },
        PersistenceTechnique { name: "Startup Folder".into(), platform: "Windows".into(), mitre_id: "T1547.001".into(), description: "Place in Startup folder".into(), detection: "Monitor Startup folder contents".into(), stealth: 2 },
        PersistenceTechnique { name: "Service creation".into(), platform: "Windows".into(), mitre_id: "T1543.003".into(), description: "Create Windows service".into(), detection: "Monitor sc.exe and service creation".into(), stealth: 5 },
        PersistenceTechnique { name: "AppInit DLLs".into(), platform: "Windows".into(), mitre_id: "T1546.010".into(), description: "Register DLL via AppInit_DLLs".into(), detection: "Monitor AppInit_DLLs registry key".into(), stealth: 7 },
        PersistenceTechnique { name: "Winlogon Helper".into(), platform: "Windows".into(), mitre_id: "T1547.004".into(), description: "Modify Winlogon notification packages".into(), detection: "Monitor Winlogon registry keys".into(), stealth: 8 },
        PersistenceTechnique { name: "BITS Job".into(), platform: "Windows".into(), mitre_id: "T1197".into(), description: "Create BITS job for download/exec".into(), detection: "Monitor bitsadmin and BITS jobs".into(), stealth: 7 },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_persistence_count() {
        assert!(persistence_catalog().len() >= 20);
    }

    #[test]
    fn test_linux_persistence() {
        let linux: Vec<_> = persistence_catalog().iter().filter(|p| p.platform == "Linux").cloned().collect();
        assert!(linux.len() >= 8);
    }

    #[test]
    fn test_windows_persistence() {
        let windows: Vec<_> = persistence_catalog().iter().filter(|p| p.platform == "Windows").cloned().collect();
        assert!(windows.len() >= 8);
    }
}

//! Windows registry monitoring — autorun, services, security settings.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryKey {
    pub path: String,
    pub values: HashMap<String, RegistryValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryValue {
    pub name: String,
    pub value_type: RegistryValueType,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegistryValueType { String, ExpandString, Binary, Dword, MultiString, Qword }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutorunEntry {
    pub location: AutorunLocation,
    pub key_path: String,
    pub value_name: String,
    pub command: String,
    pub is_suspicious: bool,
    pub suspicion_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AutorunLocation { RunKey, RunOnce, Services, ScheduledTasks, Winlogon, ShellFolders, AppInit }

/// Known autorun registry paths.
pub fn autorun_paths() -> Vec<(AutorunLocation, &'static str)> {
    vec![
        (AutorunLocation::RunKey, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (AutorunLocation::RunKey, r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (AutorunLocation::RunOnce, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (AutorunLocation::RunOnce, r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (AutorunLocation::Winlogon, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
        (AutorunLocation::AppInit, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"),
        (AutorunLocation::ShellFolders, r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"),
    ]
}

/// Detect suspicious autorun entries.
pub fn is_suspicious_autorun(entry: &AutorunEntry) -> (bool, Option<String>) {
    let suspicious_patterns = [
        "powershell", "cmd /c", "wscript", "cscript", "mshta",
        "rundll32", "regsvr32", "%temp%", "appdata", "\\temp\\",
    ];
    let cmd_lower = entry.command.to_lowercase();
    for pattern in &suspicious_patterns {
        if cmd_lower.contains(pattern) {
            return (true, Some(format!("Autorun uses suspicious command: {}", pattern)));
        }
    }
    (false, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_autorun_paths() {
        let paths = autorun_paths();
        assert!(paths.len() >= 7);
    }

    #[test]
    fn test_suspicious_autorun() {
        let entry = AutorunEntry {
            location: AutorunLocation::RunKey,
            key_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            value_name: "EvilThing".to_string(),
            command: "powershell -enc SGVsbG8=".to_string(),
            is_suspicious: false, suspicion_reason: None,
        };
        let (is_sus, reason) = is_suspicious_autorun(&entry);
        assert!(is_sus);
        assert!(reason.unwrap().contains("powershell"));
    }
}

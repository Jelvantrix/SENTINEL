//! Windows service monitoring.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsService {
    pub name: String,
    pub display_name: String,
    pub binary_path: String,
    pub start_type: ServiceStartType,
    pub service_type: String,
    pub account: String,
    pub state: ServiceState,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServiceStartType { Automatic, Manual, Disabled, Boot, System }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServiceState { Running, Stopped, Paused, StartPending, StopPending }

pub fn is_suspicious_service(svc: &WindowsService) -> (bool, Option<String>) {
    let path_lower = svc.binary_path.to_lowercase();
    if path_lower.contains("\\temp\\") || path_lower.contains("\\appdata\\") || path_lower.contains("%temp%") {
        return (true, Some(format!("Service binary in temp directory: {}", svc.binary_path)));
    }
    if svc.account.to_lowercase() == "localsystem" && !path_lower.contains("\\system32\\") && !path_lower.contains("\\syswow64\\") {
        return (true, Some("Service running as SYSTEM from non-standard path".to_string()));
    }
    (false, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suspicious_service() {
        let svc = WindowsService {
            name: "evil".to_string(), display_name: "Evil Service".to_string(),
            binary_path: r"C:\Users\test\AppData\Local\Temp\evil.exe".to_string(),
            start_type: ServiceStartType::Automatic, service_type: "Win32OwnProcess".to_string(),
            account: "LocalSystem".to_string(), state: ServiceState::Running,
        };
        let (sus, _) = is_suspicious_service(&svc);
        assert!(sus);
    }
}

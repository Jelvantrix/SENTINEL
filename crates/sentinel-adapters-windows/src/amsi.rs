//! AMSI (Antimalware Scan Interface) log parsing.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmsiEvent {
    pub app_name: String,
    pub content_name: Option<String>,
    pub content_size: u64,
    pub scan_result: AmsiResult,
    pub session_id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AmsiResult { Clean, Detected, NotDetected, BlockedByAdmin }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmsiBypassIndicator {
    pub indicator_type: String,
    pub confidence: f64,
    pub description: String,
}

pub fn detect_amsi_bypass(content: &str) -> Option<AmsiBypassIndicator> {
    let bypass_indicators = [
        ("AmsiUtils", "Direct AMSI utility manipulation"),
        ("amsiInitFailed", "AMSI initialization bypass"),
        ("AmsiScanBuffer", "AMSI scan buffer patching"),
        ("SetPreferredRunspaceType", "PowerShell runspace manipulation"),
    ];
    let lower = content.to_lowercase();
    for (pattern, desc) in &bypass_indicators {
        if lower.contains(&pattern.to_lowercase()) {
            return Some(AmsiBypassIndicator {
                indicator_type: "amsi_bypass".to_string(),
                confidence: 0.85,
                description: desc.to_string(),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_amsi_bypass_detection() {
        assert!(detect_amsi_bypass("[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')").is_some());
        assert!(detect_amsi_bypass("Write-Host 'Hello World'").is_none());
    }
}

//! WMI (Windows Management Instrumentation) query interface.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WmiQuery {
    pub namespace: String,
    pub query: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WmiResult {
    pub class_name: String,
    pub properties: HashMap<String, serde_json::Value>,
}

/// Security-relevant WMI queries.
pub fn security_queries() -> Vec<WmiQuery> {
    vec![
        WmiQuery { namespace: "root\\cimv2".to_string(), query: "SELECT * FROM Win32_Process".to_string() },
        WmiQuery { namespace: "root\\cimv2".to_string(), query: "SELECT * FROM Win32_Service WHERE StartMode='Auto'".to_string() },
        WmiQuery { namespace: "root\\cimv2".to_string(), query: "SELECT * FROM Win32_StartupCommand".to_string() },
        WmiQuery { namespace: "root\\cimv2".to_string(), query: "SELECT * FROM Win32_UserAccount WHERE Disabled=FALSE".to_string() },
        WmiQuery { namespace: "root\\cimv2".to_string(), query: "SELECT * FROM Win32_Share".to_string() },
        WmiQuery { namespace: "root\\subscription".to_string(), query: "SELECT * FROM __EventConsumer".to_string() },
        WmiQuery { namespace: "root\\subscription".to_string(), query: "SELECT * FROM __EventFilter".to_string() },
    ]
}

/// Detect WMI persistence (event subscriptions).
pub fn is_wmi_persistence(consumer_class: &str) -> bool {
    matches!(consumer_class, "CommandLineEventConsumer" | "ActiveScriptEventConsumer")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_queries() { assert!(security_queries().len() >= 5); }

    #[test]
    fn test_wmi_persistence() {
        assert!(is_wmi_persistence("CommandLineEventConsumer"));
        assert!(!is_wmi_persistence("NTEventLogEventConsumer"));
    }
}

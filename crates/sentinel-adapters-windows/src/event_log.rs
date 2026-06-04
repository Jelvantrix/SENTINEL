//! Windows Event Log (EVTX) parsing.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsEventRecord {
    pub event_id: u32,
    pub channel: String,
    pub computer: String,
    pub provider: String,
    pub level: EventLevel,
    pub timestamp: String,
    pub user_sid: Option<String>,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub event_data: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EventLevel { Critical, Error, Warning, Information, Verbose }

/// Security-relevant event IDs.
pub fn security_event_ids() -> Vec<(u32, &'static str, &'static str)> {
    vec![
        (4624, "Logon", "An account was successfully logged on"),
        (4625, "Logon Failure", "An account failed to log on"),
        (4648, "Explicit Credential Logon", "A logon was attempted using explicit credentials"),
        (4672, "Special Privileges", "Special privileges assigned to new logon"),
        (4688, "Process Creation", "A new process has been created"),
        (4689, "Process Termination", "A process has exited"),
        (4697, "Service Install", "A service was installed in the system"),
        (4698, "Scheduled Task Created", "A scheduled task was created"),
        (4720, "Account Created", "A user account was created"),
        (4726, "Account Deleted", "A user account was deleted"),
        (4728, "Member Added to Security-Enabled Group", "A member was added to a security-enabled global group"),
        (4732, "Member Added to Local Group", "A member was added to a security-enabled local group"),
        (7045, "Service Install (System)", "A new service was installed"),
        (1102, "Audit Log Cleared", "The audit log was cleared"),
    ]
}

pub fn logon_type_name(logon_type: u32) -> &'static str {
    match logon_type {
        2 => "Interactive",
        3 => "Network",
        4 => "Batch",
        5 => "Service",
        7 => "Unlock",
        8 => "NetworkCleartext",
        9 => "NewCredentials",
        10 => "RemoteInteractive",
        11 => "CachedInteractive",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_event_ids() {
        let ids = security_event_ids();
        assert!(ids.len() >= 10);
        assert!(ids.iter().any(|(id, _, _)| *id == 4624));
    }

    #[test]
    fn test_logon_types() {
        assert_eq!(logon_type_name(2), "Interactive");
        assert_eq!(logon_type_name(3), "Network");
        assert_eq!(logon_type_name(10), "RemoteInteractive");
    }
}

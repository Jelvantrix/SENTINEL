use crate::model::{IncidentPhase, TimelineEntry};
use sentinel_events::{EventClass, EventType};

/// Phase detector — classifies timeline entries into MITRE ATT&CK-aligned
/// incident phases based on event type, context, and patterns.
pub struct PhaseDetector;

impl PhaseDetector {
    pub fn new() -> Self {
        Self
    }

    /// Detect the incident phase for a single timeline entry
    pub fn detect_phase(&self, entry: &TimelineEntry) -> Option<IncidentPhase> {
        match (&entry.event_class, &entry.event_type) {
            // Identity events
            (EventClass::Identity, EventType::IdentityLogin) => {
                Some(IncidentPhase::InitialAccess)
            }
            (EventClass::Identity, EventType::IdentityPrivilegeChange) => {
                Some(IncidentPhase::PrivilegeEscalation)
            }

            // Process events
            (EventClass::Process, EventType::ProcessStart) => {
                if self.is_suspicious_execution(entry) {
                    Some(IncidentPhase::Execution)
                } else {
                    None
                }
            }
            (EventClass::Process, EventType::ProcessInject) => {
                Some(IncidentPhase::DefenseEvasion)
            }

            // File events
            (EventClass::File, EventType::FileCreate | EventType::FileWrite) => {
                if self.is_persistence_path(entry) {
                    Some(IncidentPhase::Persistence)
                } else {
                    Some(IncidentPhase::Collection)
                }
            }

            // Network events
            (EventClass::Network, EventType::NetworkConnect) => {
                if self.is_lateral_movement(entry) {
                    Some(IncidentPhase::LateralMovement)
                } else {
                    Some(IncidentPhase::Exfiltration)
                }
            }
            (EventClass::Network, EventType::NetworkDns) => {
                Some(IncidentPhase::Discovery)
            }

            // Config changes
            (EventClass::Config, EventType::ConfigChange) => {
                Some(IncidentPhase::Persistence)
            }

            _ => None,
        }
    }

    /// Annotate a batch of timeline entries with phase information
    pub fn annotate_phases(&self, entries: &mut [TimelineEntry]) {
        for entry in entries.iter_mut() {
            if entry.phase.is_none() {
                entry.phase = self.detect_phase(entry);
            }
        }
    }

    fn is_suspicious_execution(&self, entry: &TimelineEntry) -> bool {
        let summary_lower = entry.summary.to_lowercase();
        let suspicious_patterns = [
            "powershell", "cmd.exe", "wscript", "cscript", "mshta",
            "certutil", "bitsadmin", "regsvr32", "rundll32",
            "python", "perl", "bash -c", "sh -c", "curl", "wget",
            "/tmp/", "/dev/shm/",
        ];
        suspicious_patterns
            .iter()
            .any(|p| summary_lower.contains(p))
    }

    fn is_persistence_path(&self, entry: &TimelineEntry) -> bool {
        let summary_lower = entry.summary.to_lowercase();
        let persistence_paths = [
            "/etc/cron", "/etc/systemd", "/etc/init.d",
            ".bashrc", ".profile", ".ssh/authorized_keys",
            "run/", "autorun", "startup",
            "launchd", "plist",
        ];
        persistence_paths
            .iter()
            .any(|p| summary_lower.contains(p))
    }

    fn is_lateral_movement(&self, entry: &TimelineEntry) -> bool {
        let summary_lower = entry.summary.to_lowercase();
        let lateral_indicators = [
            ":22", ":3389", ":445", ":135", ":5985", ":5986",
            "ssh", "rdp", "smb", "winrm",
        ];
        lateral_indicators
            .iter()
            .any(|p| summary_lower.contains(p))
    }
}

impl Default for PhaseDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;
    use crate::model::EventDomain;

    fn make_entry(
        class: EventClass,
        event_type: EventType,
        summary: &str,
    ) -> TimelineEntry {
        TimelineEntry {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            event_class: class.clone(),
            event_type,
            hostname: "test-host".to_string(),
            actor: Some("root".to_string()),
            summary: summary.to_string(),
            severity: None,
            causal_parent: None,
            causal_children: Vec::new(),
            phase: None,
            is_baseline_deviation: false,
            domain: EventDomain::from(&class),
        }
    }

    #[test]
    fn test_phase_detection() {
        let detector = PhaseDetector::new();

        let login = make_entry(
            EventClass::Identity,
            EventType::IdentityLogin,
            "Login: admin on host1",
        );
        assert_eq!(detector.detect_phase(&login), Some(IncidentPhase::InitialAccess));

        let priv_esc = make_entry(
            EventClass::Identity,
            EventType::IdentityPrivilegeChange,
            "Privilege change: user1",
        );
        assert_eq!(
            detector.detect_phase(&priv_esc),
            Some(IncidentPhase::PrivilegeEscalation)
        );
    }

    #[test]
    fn test_suspicious_execution() {
        let detector = PhaseDetector::new();

        let powershell = make_entry(
            EventClass::Process,
            EventType::ProcessStart,
            "Process started: powershell.exe (PID 1234)",
        );
        assert_eq!(
            detector.detect_phase(&powershell),
            Some(IncidentPhase::Execution)
        );
    }

    #[test]
    fn test_persistence_detection() {
        let detector = PhaseDetector::new();

        let cron_write = make_entry(
            EventClass::File,
            EventType::FileWrite,
            "File write: /etc/cron.d/backdoor",
        );
        assert_eq!(
            detector.detect_phase(&cron_write),
            Some(IncidentPhase::Persistence)
        );
    }
}

//! Activity monitor — captures all activity within the sandbox for analysis.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Activity event types captured within the sandbox.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ActivityType {
    /// Process created.
    ProcessCreate,
    /// Process terminated.
    ProcessTerminate,
    /// File created.
    FileCreate,
    /// File modified.
    FileModify,
    /// File deleted.
    FileDelete,
    /// File read.
    FileRead,
    /// Registry key modified (Windows sandbox).
    RegistryModify,
    /// Network connection.
    NetworkConnect,
    /// DNS query.
    DnsQuery,
    /// Module/DLL loaded.
    ModuleLoad,
    /// System call.
    Syscall,
    /// Memory modification (RWX allocation).
    MemoryModify,
    /// Privilege escalation attempt.
    PrivilegeEscalation,
    /// Anti-analysis technique detected.
    AntiAnalysis,
}

/// A captured activity event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    /// Event ID.
    pub event_id: Uuid,
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Activity type.
    pub activity_type: ActivityType,
    /// Process that generated the activity.
    pub process_name: String,
    /// Process ID.
    pub pid: u32,
    /// Details.
    pub details: String,
    /// Is this suspicious.
    pub is_suspicious: bool,
    /// Threat score (0-100).
    pub threat_score: u32,
}

/// Activity monitor that tracks all sandbox activity.
pub struct ActivityMonitor {
    /// Captured events.
    events: Vec<ActivityEvent>,
    /// Suspicious patterns detected.
    patterns: Vec<String>,
}

impl ActivityMonitor {
    /// Create a new monitor.
    pub fn new() -> Self {
        Self { events: Vec::new(), patterns: Vec::new() }
    }

    /// Record an activity event.
    pub fn record(&mut self, event: ActivityEvent) {
        if event.is_suspicious {
            self.detect_patterns(&event);
        }
        self.events.push(event);
    }

    /// Get all events.
    pub fn events(&self) -> &[ActivityEvent] {
        &self.events
    }

    /// Get suspicious events only.
    pub fn suspicious_events(&self) -> Vec<&ActivityEvent> {
        self.events.iter().filter(|e| e.is_suspicious).collect()
    }

    /// Get detected patterns.
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    /// Get event count.
    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    fn detect_patterns(&mut self, event: &ActivityEvent) {
        let details_lower = event.details.to_lowercase();

        // Anti-VM detection
        if details_lower.contains("vmware") || details_lower.contains("virtualbox")
            || details_lower.contains("vbox") || details_lower.contains("qemu")
            || details_lower.contains("hyperv") {
            self.patterns.push("Anti-VM detection technique — malware checking for virtualization".to_string());
        }

        // Anti-debug detection
        if details_lower.contains("isdebuggerpresent") || details_lower.contains("ptrace")
            || details_lower.contains("ntqueryinformationprocess") {
            self.patterns.push("Anti-debug technique — malware detecting debugger presence".to_string());
        }

        // Sandbox evasion via timing
        if details_lower.contains("sleep") && details_lower.contains("long") {
            self.patterns.push("Sandbox evasion — extended sleep to outlast analysis timeout".to_string());
        }

        // Persistence installation
        if event.activity_type == ActivityType::FileCreate {
            let persistence_paths = ["/etc/cron", "/etc/systemd", "/etc/init.d", "startup", "run\\"];
            if persistence_paths.iter().any(|p| details_lower.contains(p)) {
                self.patterns.push("Persistence mechanism installed".to_string());
            }
        }
    }
}

impl Default for ActivityMonitor {
    fn default() -> Self { Self::new() }
}

/// Classify activity as malicious based on behavior patterns.
pub fn classify_activity(events: &[ActivityEvent]) -> MalwareClassification {
    let suspicious_count = events.iter().filter(|e| e.is_suspicious).count();
    let has_network = events.iter().any(|e| e.activity_type == ActivityType::NetworkConnect);
    let has_file_mod = events.iter().any(|e| e.activity_type == ActivityType::FileModify);
    let has_priv_esc = events.iter().any(|e| e.activity_type == ActivityType::PrivilegeEscalation);
    let has_anti_analysis = events.iter().any(|e| e.activity_type == ActivityType::AntiAnalysis);

    let threat_score = suspicious_count as u32 * 10
        + if has_network { 15 } else { 0 }
        + if has_file_mod { 10 } else { 0 }
        + if has_priv_esc { 25 } else { 0 }
        + if has_anti_analysis { 20 } else { 0 };

    let verdict = match threat_score {
        0..=10 => Verdict::Clean,
        11..=30 => Verdict::Suspicious,
        31..=60 => Verdict::LikelyMalicious,
        _ => Verdict::Malicious,
    };

    MalwareClassification {
        verdict,
        threat_score: threat_score.min(100),
        behaviors: events.iter()
            .filter(|e| e.is_suspicious)
            .map(|e| format!("{:?}: {}", e.activity_type, e.details))
            .collect(),
        has_network_activity: has_network,
        has_persistence: events.iter().any(|e| {
            e.activity_type == ActivityType::FileCreate && e.details.to_lowercase().contains("cron")
        }),
        has_anti_analysis,
    }
}

/// Malware classification result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MalwareClassification {
    /// Verdict.
    pub verdict: Verdict,
    /// Threat score (0-100).
    pub threat_score: u32,
    /// Suspicious behaviors detected.
    pub behaviors: Vec<String>,
    /// Has network activity.
    pub has_network_activity: bool,
    /// Has persistence mechanism.
    pub has_persistence: bool,
    /// Uses anti-analysis techniques.
    pub has_anti_analysis: bool,
}

/// Analysis verdict.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Verdict {
    /// No malicious behavior.
    Clean,
    /// Some suspicious behavior.
    Suspicious,
    /// Likely malicious.
    LikelyMalicious,
    /// Confirmed malicious.
    Malicious,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_activity_monitor() {
        let mut monitor = ActivityMonitor::new();
        monitor.record(ActivityEvent {
            event_id: Uuid::now_v7(), timestamp: Utc::now(),
            activity_type: ActivityType::ProcessCreate,
            process_name: "malware.exe".to_string(), pid: 1234,
            details: "Checking for VMware tools".to_string(),
            is_suspicious: true, threat_score: 50,
        });
        assert_eq!(monitor.event_count(), 1);
        assert_eq!(monitor.suspicious_events().len(), 1);
        assert!(!monitor.patterns().is_empty());
    }

    #[test]
    fn test_classify_clean() {
        let events = vec![ActivityEvent {
            event_id: Uuid::now_v7(), timestamp: Utc::now(),
            activity_type: ActivityType::FileRead,
            process_name: "app.exe".to_string(), pid: 100,
            details: "Read config file".to_string(),
            is_suspicious: false, threat_score: 0,
        }];
        let result = classify_activity(&events);
        assert_eq!(result.verdict, Verdict::Clean);
    }

    #[test]
    fn test_classify_malicious() {
        let events = vec![
            ActivityEvent { event_id: Uuid::now_v7(), timestamp: Utc::now(), activity_type: ActivityType::AntiAnalysis, process_name: "malware.exe".to_string(), pid: 100, details: "IsDebuggerPresent".to_string(), is_suspicious: true, threat_score: 50 },
            ActivityEvent { event_id: Uuid::now_v7(), timestamp: Utc::now(), activity_type: ActivityType::PrivilegeEscalation, process_name: "malware.exe".to_string(), pid: 100, details: "Attempted privilege escalation".to_string(), is_suspicious: true, threat_score: 80 },
            ActivityEvent { event_id: Uuid::now_v7(), timestamp: Utc::now(), activity_type: ActivityType::NetworkConnect, process_name: "malware.exe".to_string(), pid: 100, details: "C2 beacon".to_string(), is_suspicious: true, threat_score: 70 },
        ];
        let result = classify_activity(&events);
        assert_eq!(result.verdict, Verdict::Malicious);
        assert!(result.threat_score >= 60);
    }
}

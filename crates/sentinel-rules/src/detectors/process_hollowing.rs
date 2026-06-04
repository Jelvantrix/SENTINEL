//! Process hollowing and injection detection.

use serde::{Deserialize, Serialize};

/// Injection technique types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum InjectionType {
    ProcessHollowing, ClassicDllInjection, ReflectiveDllInjection,
    ProcessDoppelganging, AtomBombing, EarlyBirdApc,
    ThreadHijacking, QueueUserApc, SetWindowsHookEx,
}

/// Injection detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InjectionAlert {
    /// Type of injection.
    pub injection_type: InjectionType,
    /// Source (injector) process.
    pub source_pid: u32,
    /// Target process.
    pub target_pid: u32,
    /// Confidence (0.0–1.0).
    pub confidence: f64,
    /// MITRE technique.
    pub mitre_technique: String,
    /// Description.
    pub description: String,
}

/// API call sequence suspicious of process hollowing.
pub fn hollowing_api_sequence() -> Vec<Vec<&'static str>> {
    vec![
        vec!["CreateProcess(SUSPENDED)", "NtUnmapViewOfSection", "VirtualAllocEx", "WriteProcessMemory", "SetThreadContext", "ResumeThread"],
        vec!["CreateProcess(SUSPENDED)", "NtUnmapViewOfSection", "NtMapViewOfSection", "ResumeThread"],
    ]
}

/// Detect suspicious cross-process memory operations.
pub fn detect_cross_process_write(source_pid: u32, target_pid: u32, api_call: &str) -> Option<InjectionAlert> {
    if source_pid == target_pid { return None; }
    let suspicious_apis = ["WriteProcessMemory", "NtWriteVirtualMemory", "VirtualAllocEx", "NtMapViewOfSection"];
    let api_lower = api_call.to_lowercase();
    if suspicious_apis.iter().any(|a| api_lower.contains(&a.to_lowercase())) {
        Some(InjectionAlert {
            injection_type: InjectionType::ClassicDllInjection,
            source_pid, target_pid,
            confidence: 0.7,
            mitre_technique: "T1055".to_string(),
            description: format!("Cross-process memory write: PID {source_pid} -> PID {target_pid} via {api_call}"),
        })
    } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cross_process() {
        let alert = detect_cross_process_write(100, 200, "WriteProcessMemory");
        assert!(alert.is_some());
    }

    #[test]
    fn test_same_process() {
        assert!(detect_cross_process_write(100, 100, "WriteProcessMemory").is_none());
    }

    #[test]
    fn test_hollowing_sequences() { assert!(hollowing_api_sequence().len() >= 2); }
}

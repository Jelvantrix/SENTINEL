//! Fileless malware detection — memory-only, script-based, and reflective loading.

use serde::{Deserialize, Serialize};

/// Fileless attack indicator types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FilelessIndicator {
    /// PowerShell executing encoded commands.
    EncodedPowershell,
    /// Process with RWX memory regions and no backing file.
    AnonymousRwx,
    /// Script interpreter spawned by unusual parent.
    ScriptFromUnusualParent,
    /// WMI event subscription persistence.
    WmiPersistence,
    /// .NET assembly loaded from memory (Reflection.Assembly.Load).
    ReflectiveLoad,
    /// Process running from memfd (Linux).
    MemfdExecution,
    /// Deleted executable still running.
    DeletedExecutable,
}

/// Fileless detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilelessAlert {
    /// Type of fileless indicator.
    pub indicator: FilelessIndicator,
    /// Confidence (0.0–1.0).
    pub confidence: f64,
    /// Description.
    pub description: String,
    /// Process ID.
    pub pid: Option<u32>,
    /// Associated MITRE technique.
    pub mitre_technique: String,
}

/// Detect encoded PowerShell execution.
pub fn detect_encoded_powershell(command_line: &str) -> Option<FilelessAlert> {
    let lower = command_line.to_lowercase();
    let indicators = ["-enc", "-encodedcommand", "-ec", "frombase64string", "iex(", "invoke-expression"];
    if indicators.iter().any(|i| lower.contains(i)) {
        Some(FilelessAlert {
            indicator: FilelessIndicator::EncodedPowershell,
            confidence: 0.85,
            description: "PowerShell executing encoded or obfuscated commands".to_string(),
            pid: None, mitre_technique: "T1059.001".to_string(),
        })
    } else { None }
}

/// Detect script interpreter spawned by unusual parent.
pub fn detect_unusual_script_parent(parent_exe: &str, child_exe: &str) -> Option<FilelessAlert> {
    let scripts = ["powershell", "cmd.exe", "wscript", "cscript", "bash", "python", "perl"];
    let unusual_parents = ["winword", "excel", "outlook", "acrobat", "svchost", "wmiprvse"];

    let child_lower = child_exe.to_lowercase();
    let parent_lower = parent_exe.to_lowercase();

    let is_script = scripts.iter().any(|s| child_lower.contains(s));
    let is_unusual = unusual_parents.iter().any(|p| parent_lower.contains(p));

    if is_script && is_unusual {
        Some(FilelessAlert {
            indicator: FilelessIndicator::ScriptFromUnusualParent,
            confidence: 0.8,
            description: format!("{child_exe} spawned by unusual parent {parent_exe}"),
            pid: None, mitre_technique: "T1059".to_string(),
        })
    } else { None }
}

/// Detect memfd execution (Linux).
pub fn detect_memfd_execution(exe_path: &str) -> Option<FilelessAlert> {
    if exe_path.contains("/memfd:") || exe_path.contains("(deleted)") {
        Some(FilelessAlert {
            indicator: if exe_path.contains("/memfd:") {
                FilelessIndicator::MemfdExecution
            } else {
                FilelessIndicator::DeletedExecutable
            },
            confidence: 0.9,
            description: format!("Process running from non-file-backed path: {exe_path}"),
            pid: None, mitre_technique: "T1620".to_string(),
        })
    } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encoded_powershell() {
        assert!(detect_encoded_powershell("powershell.exe -enc SGVsbG8gV29ybGQ=").is_some());
        assert!(detect_encoded_powershell("powershell.exe Get-Process").is_none());
    }

    #[test]
    fn test_unusual_parent() {
        assert!(detect_unusual_script_parent("WINWORD.EXE", "cmd.exe").is_some());
        assert!(detect_unusual_script_parent("explorer.exe", "cmd.exe").is_none());
    }

    #[test]
    fn test_memfd() {
        assert!(detect_memfd_execution("/proc/self/fd/3 -> /memfd:payload").is_some());
        assert!(detect_memfd_execution("/usr/bin/bash").is_none());
    }
}

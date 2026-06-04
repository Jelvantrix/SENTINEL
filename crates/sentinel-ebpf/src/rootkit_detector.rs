//! Rootkit detection — detect hidden processes, files, network connections, and kernel hooks.

use serde::{Deserialize, Serialize};

/// Rootkit detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootkitScan {
    /// Hidden processes found.
    pub hidden_processes: Vec<HiddenProcess>,
    /// Hidden files found.
    pub hidden_files: Vec<String>,
    /// Hidden network connections.
    pub hidden_connections: Vec<HiddenConnection>,
    /// Kernel hook anomalies.
    pub kernel_hooks: Vec<KernelHook>,
    /// Overall rootkit score (0-100).
    pub rootkit_score: u32,
}

/// A process hidden from userspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HiddenProcess {
    /// PID visible to kernel but not /proc.
    pub pid: u32,
    /// Process name if recoverable.
    pub name: Option<String>,
    /// Detection method.
    pub detection_method: String,
}

/// A hidden network connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HiddenConnection {
    /// Local address.
    pub local_addr: String,
    /// Remote address.
    pub remote_addr: String,
    /// Protocol.
    pub protocol: String,
    /// Hidden from netstat/ss.
    pub hidden_from: Vec<String>,
}

/// Detected kernel hook.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelHook {
    /// Hook type.
    pub hook_type: HookType,
    /// Function hooked.
    pub function: String,
    /// Suspicious address.
    pub address: String,
    /// Module name if identifiable.
    pub module: Option<String>,
}

/// Types of kernel hooks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum HookType {
    /// System call table modification.
    SyscallTable,
    /// Interrupt Descriptor Table modification.
    Idt,
    /// Virtual File System hook.
    Vfs,
    /// Netfilter hook.
    Netfilter,
    /// Function pointer redirect.
    FunctionPointer,
    /// Inline hook (code patching).
    InlineHook,
}

/// Cross-reference process lists to detect hidden processes.
pub fn cross_reference_processes(proc_pids: &[u32], kernel_pids: &[u32]) -> Vec<HiddenProcess> {
    kernel_pids.iter()
        .filter(|pid| !proc_pids.contains(pid))
        .map(|&pid| HiddenProcess {
            pid,
            name: None,
            detection_method: "Cross-reference /proc vs kernel task list".to_string(),
        })
        .collect()
}

/// Known rootkit signatures and indicators.
pub fn rootkit_indicators() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/dev/.hidden", "Hidden device file"),
        ("/usr/lib/.hidden", "Hidden library directory"),
        ("/etc/ld.so.preload", "LD_PRELOAD rootkit indicator"),
        ("/proc/modules suspicious", "Kernel module tampering"),
        ("libprocesshider.so", "Process hiding library"),
        ("diamorphine", "Diamorphine rootkit"),
        ("reptile", "Reptile rootkit"),
        ("bdvl", "BDVL rootkit"),
        ("jynx2", "Jynx2 rootkit"),
        ("azazel", "Azazel rootkit"),
        ("vlany", "Vlany rootkit"),
    ]
}

/// Check for LD_PRELOAD-based rootkits.
pub fn check_ld_preload(preload_content: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for line in preload_content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            findings.push(format!("LD_PRELOAD entry: {trimmed} — potential userspace rootkit"));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cross_reference() {
        let proc_pids = vec![1, 2, 3, 100, 200];
        let kernel_pids = vec![1, 2, 3, 100, 200, 666];
        let hidden = cross_reference_processes(&proc_pids, &kernel_pids);
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].pid, 666);
    }

    #[test]
    fn test_rootkit_indicators() {
        assert!(rootkit_indicators().len() >= 10);
    }

    #[test]
    fn test_ld_preload() {
        let content = "/usr/lib/evil.so\n# comment\n/tmp/rootkit.so\n";
        let findings = check_ld_preload(content);
        assert_eq!(findings.len(), 2);
    }
}

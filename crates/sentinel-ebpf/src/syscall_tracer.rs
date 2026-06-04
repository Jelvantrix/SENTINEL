//! Syscall tracing — monitor every system call at the kernel level.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Traced syscall event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallEvent {
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Process ID.
    pub pid: u32,
    /// Thread ID.
    pub tid: u32,
    /// Process name.
    pub comm: String,
    /// Syscall number.
    pub syscall_nr: u32,
    /// Syscall name.
    pub syscall_name: String,
    /// Arguments.
    pub args: Vec<String>,
    /// Return value.
    pub ret: i64,
    /// Duration (nanoseconds).
    pub duration_ns: u64,
}

/// Suspicious syscall patterns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SuspiciousSyscallPattern {
    /// Process executing from /tmp or /dev/shm.
    TempExecution,
    /// Memfd create + exec (fileless execution).
    MemfdExec,
    /// Ptrace attach to another process.
    PtraceAttach,
    /// Modifying kernel modules.
    KernelModuleLoad,
    /// Changing file permissions to setuid.
    SetuidChange,
    /// Unlink after exec (delete-on-run).
    UnlinkAfterExec,
    /// Socket creation in unexpected context.
    UnexpectedSocket,
    /// Keylogging via input device access.
    InputDeviceAccess,
}

/// Map syscall number to name (x86_64).
pub fn syscall_name(nr: u32) -> &'static str {
    match nr {
        0 => "read", 1 => "write", 2 => "open", 3 => "close",
        9 => "mmap", 10 => "mprotect", 11 => "munmap",
        56 => "clone", 57 => "fork", 59 => "execve",
        60 => "exit", 62 => "kill", 87 => "unlink",
        101 => "ptrace", 175 => "init_module", 176 => "delete_module",
        217 => "getdents64", 257 => "openat", 319 => "memfd_create",
        _ => "unknown",
    }
}

/// Detect suspicious syscall patterns from a sequence.
pub fn detect_suspicious_patterns(events: &[SyscallEvent]) -> Vec<(SuspiciousSyscallPattern, Vec<usize>)> {
    let mut findings = Vec::new();

    for (i, event) in events.iter().enumerate() {
        // Memfd + exec pattern
        if event.syscall_name == "memfd_create" {
            if events[i..].iter().any(|e| e.pid == event.pid && e.syscall_name == "execve") {
                findings.push((SuspiciousSyscallPattern::MemfdExec, vec![i]));
            }
        }
        // Ptrace on another process
        if event.syscall_name == "ptrace" && !event.args.is_empty() && event.args[0].contains("ATTACH") {
            findings.push((SuspiciousSyscallPattern::PtraceAttach, vec![i]));
        }
        // Kernel module loading
        if event.syscall_name == "init_module" || event.syscall_name == "delete_module" {
            findings.push((SuspiciousSyscallPattern::KernelModuleLoad, vec![i]));
        }
        // Temp dir execution
        if event.syscall_name == "execve" && event.args.iter().any(|a| a.starts_with("/tmp/") || a.starts_with("/dev/shm/")) {
            findings.push((SuspiciousSyscallPattern::TempExecution, vec![i]));
        }
    }
    findings
}

/// High-risk syscalls that should always be logged.
pub fn high_risk_syscalls() -> Vec<(u32, &'static str, &'static str)> {
    vec![
        (59, "execve", "Process execution"),
        (319, "memfd_create", "Anonymous file creation (fileless execution)"),
        (101, "ptrace", "Process tracing/debugging"),
        (175, "init_module", "Kernel module loading"),
        (176, "delete_module", "Kernel module removal"),
        (56, "clone", "Process/thread creation"),
        (62, "kill", "Signal sending"),
        (87, "unlink", "File deletion"),
        (10, "mprotect", "Memory protection change"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_syscall_name() {
        assert_eq!(syscall_name(59), "execve");
        assert_eq!(syscall_name(319), "memfd_create");
    }

    #[test]
    fn test_suspicious_temp_exec() {
        let events = vec![SyscallEvent {
            timestamp: Utc::now(), pid: 100, tid: 100, comm: "evil".into(),
            syscall_nr: 59, syscall_name: "execve".into(),
            args: vec!["/tmp/backdoor".into()], ret: 0, duration_ns: 100,
        }];
        let findings = detect_suspicious_patterns(&events);
        assert!(findings.iter().any(|(p, _)| *p == SuspiciousSyscallPattern::TempExecution));
    }

    #[test]
    fn test_high_risk_count() {
        assert!(high_risk_syscalls().len() >= 8);
    }
}

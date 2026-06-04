//! Credential monitoring — detect credential access and dumping in memory.

use serde::{Deserialize, Serialize};

/// Credential access event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialAccessEvent {
    /// Accessing PID.
    pub accessor_pid: u32,
    /// Accessor process name.
    pub accessor_name: String,
    /// Target (LSASS, SAM, etc.).
    pub target: CredentialTarget,
    /// Access type.
    pub access_type: AccessType,
    /// Severity (1-10).
    pub severity: u8,
}

/// Credential targets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CredentialTarget {
    /// LSASS process.
    Lsass,
    /// SAM database.
    Sam,
    /// NTDS.dit.
    Ntds,
    /// /etc/shadow.
    Shadow,
    /// Keychain.
    Keychain,
    /// Browser credential store.
    BrowserStore,
    /// SSH keys.
    SshKeys,
    /// Kerberos tickets.
    KerberosTickets,
}

/// Access types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AccessType {
    /// Memory read.
    MemoryRead,
    /// File read.
    FileRead,
    /// Process open.
    ProcessOpen,
    /// Debug attach.
    DebugAttach,
}

/// Known credential dumping processes.
pub fn credential_dumper_names() -> Vec<&'static str> {
    vec![
        "mimikatz", "procdump", "lazagne", "gsecdump", "pwdump",
        "secretsdump", "crackmapexec", "rubeus", "kekeo",
        "pypykatz", "nanodump", "handlekatz", "lsassy",
        "wce", "fgdump", "hashdump",
    ]
}

/// Check if a process name matches known credential dumpers.
pub fn is_credential_dumper(process_name: &str) -> bool {
    let lower = process_name.to_lowercase();
    credential_dumper_names().iter().any(|d| lower.contains(d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_dumper_detection() {
        assert!(is_credential_dumper("mimikatz.exe"));
        assert!(is_credential_dumper("procdump64.exe"));
        assert!(!is_credential_dumper("notepad.exe"));
    }

    #[test]
    fn test_dumper_list() {
        assert!(credential_dumper_names().len() >= 12);
    }
}

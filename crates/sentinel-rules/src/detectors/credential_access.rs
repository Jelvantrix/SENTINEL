//! Credential access detection — LSASS access, credential dumping, Kerberoasting.

use serde::{Deserialize, Serialize};

/// Credential access technique types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CredentialTechnique {
    LsassAccess, SamDump, NtdsExtraction, CredentialManagerAccess,
    Kerberoasting, AsRepRoasting, DcSync, PasswordSpraying,
    KeychainAccess, BrowserCredentialTheft, SshKeyTheft,
}

/// Credential access alert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialAlert {
    /// Technique detected.
    pub technique: CredentialTechnique,
    /// Source process.
    pub process_name: String,
    /// Target.
    pub target: String,
    /// Confidence.
    pub confidence: f64,
    /// MITRE technique.
    pub mitre_technique: String,
}

/// Detect LSASS memory access.
pub fn detect_lsass_access(target_process: &str, access_mask: u32) -> Option<CredentialAlert> {
    if target_process.to_lowercase().contains("lsass") && (access_mask & 0x0010) != 0 {
        Some(CredentialAlert {
            technique: CredentialTechnique::LsassAccess,
            process_name: String::new(),
            target: target_process.to_string(),
            confidence: 0.9,
            mitre_technique: "T1003.001".to_string(),
        })
    } else { None }
}

/// Known credential dumping tools.
pub fn credential_dumping_tools() -> Vec<&'static str> {
    vec![
        "mimikatz", "procdump", "lazagne", "gsecdump", "pwdump",
        "secretsdump", "crackmapexec", "rubeus", "kekeo", "pypykatz",
        "nanodump", "handlekatz", "lsassy", "impacket",
    ]
}

/// Detect known credential dumping tool execution.
pub fn detect_credential_tool(executable: &str) -> Option<CredentialAlert> {
    let exe_lower = executable.to_lowercase();
    for tool in credential_dumping_tools() {
        if exe_lower.contains(tool) {
            return Some(CredentialAlert {
                technique: CredentialTechnique::LsassAccess,
                process_name: executable.to_string(),
                target: "credentials".to_string(),
                confidence: 0.95,
                mitre_technique: "T1003".to_string(),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lsass_access() {
        assert!(detect_lsass_access("lsass.exe", 0x1010).is_some());
        assert!(detect_lsass_access("svchost.exe", 0x1010).is_none());
    }

    #[test]
    fn test_credential_tools() {
        assert!(detect_credential_tool("mimikatz.exe").is_some());
        assert!(detect_credential_tool("notepad.exe").is_none());
    }
}

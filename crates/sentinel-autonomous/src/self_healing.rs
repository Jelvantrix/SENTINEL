//! Self-healing — detect and auto-restore tampered configurations.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Configuration baseline entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigBaseline {
    /// File path.
    pub path: String,
    /// Expected SHA-256 hash.
    pub expected_hash: String,
    /// Backup content.
    pub backup: Option<String>,
    /// Is this file critical.
    pub is_critical: bool,
}

/// Healing action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealingAction {
    /// File affected.
    pub path: String,
    /// What changed.
    pub change_type: ChangeType,
    /// Action taken.
    pub action: String,
    /// Success.
    pub success: bool,
}

/// Types of configuration changes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChangeType {
    /// File was modified.
    Modified,
    /// File was deleted.
    Deleted,
    /// Permissions changed.
    PermissionChanged,
    /// New unauthorized file.
    Unauthorized,
}

/// Check a file's integrity against baseline.
pub fn check_integrity(content: &[u8], expected_hash: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(content);
    let hash = format!("{:x}", hasher.finalize());
    hash == expected_hash
}

/// Hash content.
pub fn hash_content(content: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content);
    format!("{:x}", hasher.finalize())
}

/// Critical system files that should be monitored.
pub fn critical_system_files() -> Vec<&'static str> {
    vec![
        "/etc/passwd", "/etc/shadow", "/etc/sudoers",
        "/etc/ssh/sshd_config", "/etc/pam.d/sshd",
        "/etc/ld.so.preload", "/etc/hosts",
        "/etc/crontab", "/etc/resolv.conf",
        "/root/.ssh/authorized_keys",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_integrity_check() {
        let content = b"test content";
        let hash = hash_content(content);
        assert!(check_integrity(content, &hash));
        assert!(!check_integrity(b"modified", &hash));
    }

    #[test]
    fn test_critical_files() {
        assert!(critical_system_files().len() >= 8);
    }
}

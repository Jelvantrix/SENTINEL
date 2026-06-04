//! Cryptographic audit log — tamper-evident, append-only log with hash chaining.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A single entry in the cryptographic audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    /// Unique entry ID.
    pub entry_id: Uuid,
    /// Sequence number (monotonic).
    pub sequence: u64,
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Actor who performed the action.
    pub actor: String,
    /// Action performed.
    pub action: AuditAction,
    /// Target resource.
    pub target: String,
    /// Hash of the previous entry (chain integrity).
    pub prev_hash: String,
    /// Hash of this entry including all fields.
    pub entry_hash: String,
    /// Details.
    pub details: String,
}

/// Audit action types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuditAction {
    /// Evidence access.
    EvidenceAccess,
    /// Evidence export.
    EvidenceExport,
    /// Case modification.
    CaseModify,
    /// Alert acknowledgement.
    AlertAck,
    /// Rule change.
    RuleChange,
    /// Configuration change.
    ConfigChange,
    /// User login.
    UserLogin,
    /// User logout.
    UserLogout,
    /// Policy modification.
    PolicyModify,
    /// Response action.
    ResponseAction,
}

/// Append-only cryptographic audit log.
pub struct CryptoAuditLog {
    entries: Vec<AuditLogEntry>,
    next_sequence: u64,
}

impl CryptoAuditLog {
    /// Create a new audit log.
    pub fn new() -> Self {
        Self { entries: Vec::new(), next_sequence: 0 }
    }

    /// Append an entry to the audit log.
    pub fn append(&mut self, actor: &str, action: AuditAction, target: &str, details: &str) -> AuditLogEntry {
        let prev_hash = self.entries.last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "genesis".to_string());

        let entry_id = Uuid::now_v7();
        let sequence = self.next_sequence;
        let timestamp = Utc::now();

        let hash_input = format!("{entry_id}|{sequence}|{timestamp}|{actor}|{action:?}|{target}|{details}|{prev_hash}");
        let mut hasher = Sha256::new();
        hasher.update(hash_input.as_bytes());
        let entry_hash = format!("{:x}", hasher.finalize());

        let entry = AuditLogEntry {
            entry_id, sequence, timestamp,
            actor: actor.to_string(),
            action, target: target.to_string(),
            prev_hash, entry_hash,
            details: details.to_string(),
        };

        self.entries.push(entry.clone());
        self.next_sequence += 1;
        entry
    }

    /// Verify the integrity of the entire audit chain.
    pub fn verify_integrity(&self) -> bool {
        for (i, entry) in self.entries.iter().enumerate() {
            if i == 0 {
                if entry.prev_hash != "genesis" { return false; }
            } else if entry.prev_hash != self.entries[i - 1].entry_hash {
                return false;
            }

            let hash_input = format!(
                "{}|{}|{}|{}|{:?}|{}|{}|{}",
                entry.entry_id, entry.sequence, entry.timestamp,
                entry.actor, entry.action, entry.target,
                entry.details, entry.prev_hash
            );
            let mut hasher = Sha256::new();
            hasher.update(hash_input.as_bytes());
            let computed = format!("{:x}", hasher.finalize());
            if computed != entry.entry_hash { return false; }
        }
        true
    }

    /// Get all entries.
    pub fn entries(&self) -> &[AuditLogEntry] {
        &self.entries
    }

    /// Get entry count.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for CryptoAuditLog {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_append_and_verify() {
        let mut log = CryptoAuditLog::new();
        log.append("analyst", AuditAction::EvidenceAccess, "evidence-001", "Viewed evidence");
        log.append("analyst", AuditAction::CaseModify, "case-001", "Added note");
        log.append("admin", AuditAction::RuleChange, "rule-sigma-001", "Updated detection rule");
        assert_eq!(log.len(), 3);
        assert!(log.verify_integrity());
    }

    #[test]
    fn test_tamper_detection() {
        let mut log = CryptoAuditLog::new();
        log.append("analyst", AuditAction::EvidenceAccess, "ev-1", "access");
        log.append("analyst", AuditAction::CaseModify, "case-1", "modify");

        // Tamper with entry
        log.entries[0].details = "tampered".to_string();
        assert!(!log.verify_integrity());
    }

    #[test]
    fn test_genesis() {
        let mut log = CryptoAuditLog::new();
        let entry = log.append("system", AuditAction::ConfigChange, "init", "System initialized");
        assert_eq!(entry.prev_hash, "genesis");
        assert_eq!(entry.sequence, 0);
    }
}

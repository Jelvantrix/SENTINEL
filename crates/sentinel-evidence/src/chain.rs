use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Chain-of-custody entry — immutable, append-only record of evidence handling
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyEntry {
    pub entry_id: Uuid,
    pub evidence_id: Uuid,
    pub action: CustodyAction,
    pub performed_by: String,
    pub performed_at: DateTime<Utc>,
    pub notes: Option<String>,
    pub previous_entry_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyAction {
    Created,
    Accessed,
    Reviewed,
    Exported,
    Transferred,
    Verified,
    Sealed,
}

/// In-memory chain-of-custody manager
pub struct CustodyChain {
    entries: Vec<CustodyEntry>,
}

impl CustodyChain {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn append(&mut self, evidence_id: Uuid, action: CustodyAction, performed_by: String) {
        let previous_hash = self.entries.last().map(|e| {
            crate::vault::compute_sha256(serde_json::to_string(e).unwrap_or_default().as_bytes())
        });

        self.entries.push(CustodyEntry {
            entry_id: Uuid::new_v4(),
            evidence_id,
            action,
            performed_by,
            performed_at: Utc::now(),
            notes: None,
            previous_entry_hash: previous_hash,
        });
    }

    pub fn entries(&self) -> &[CustodyEntry] {
        &self.entries
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

impl Default for CustodyChain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_custody_chain() {
        let mut chain = CustodyChain::new();
        let eid = Uuid::new_v4();

        chain.append(eid, CustodyAction::Created, "analyst1".to_string());
        chain.append(eid, CustodyAction::Reviewed, "analyst2".to_string());
        chain.append(eid, CustodyAction::Exported, "analyst1".to_string());

        assert_eq!(chain.entry_count(), 3);
        assert!(chain.entries()[1].previous_entry_hash.is_some());
        assert!(chain.entries()[2].previous_entry_hash.is_some());
    }
}

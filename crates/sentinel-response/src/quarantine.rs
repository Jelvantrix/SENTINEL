use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Quarantine manager — handles artifact quarantine with audit trail.
pub struct QuarantineManager {
    items: Vec<QuarantineItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub item_id: Uuid,
    pub original_path: String,
    pub quarantine_path: String,
    pub item_type: QuarantineItemType,
    pub hash_sha256: String,
    pub quarantined_by: String,
    pub quarantined_at: DateTime<Utc>,
    pub reason: String,
    pub status: QuarantineStatus,
    pub related_case: Option<Uuid>,
    pub audit_log: Vec<QuarantineAuditEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineItemType {
    File,
    RegistryKey,
    ScheduledTask,
    Service,
    Certificate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    Quarantined,
    Released,
    Deleted,
    UnderReview,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineAuditEntry {
    pub timestamp: DateTime<Utc>,
    pub action: String,
    pub performed_by: String,
    pub details: Option<String>,
}

impl QuarantineManager {
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Quarantine an artifact
    pub fn quarantine(
        &mut self,
        original_path: &str,
        item_type: QuarantineItemType,
        hash: &str,
        analyst: &str,
        reason: &str,
        case_id: Option<Uuid>,
    ) -> Uuid {
        let item_id = Uuid::new_v4();
        let quarantine_path = format!("/vault/quarantine/{}/{}", item_id, 
            original_path.split('/').next_back().unwrap_or("artifact"));

        let item = QuarantineItem {
            item_id,
            original_path: original_path.to_string(),
            quarantine_path,
            item_type,
            hash_sha256: hash.to_string(),
            quarantined_by: analyst.to_string(),
            quarantined_at: Utc::now(),
            reason: reason.to_string(),
            status: QuarantineStatus::Quarantined,
            related_case: case_id,
            audit_log: vec![QuarantineAuditEntry {
                timestamp: Utc::now(),
                action: "quarantined".to_string(),
                performed_by: analyst.to_string(),
                details: Some(reason.to_string()),
            }],
        };

        self.items.push(item);
        item_id
    }

    /// Release an item from quarantine
    pub fn release(&mut self, item_id: &Uuid, analyst: &str, reason: &str) -> crate::Result<()> {
        let item = self
            .items
            .iter_mut()
            .find(|i| i.item_id == *item_id)
            .ok_or_else(|| crate::ResponseError::Failed("Quarantine item not found".to_string()))?;

        item.status = QuarantineStatus::Released;
        item.audit_log.push(QuarantineAuditEntry {
            timestamp: Utc::now(),
            action: "released".to_string(),
            performed_by: analyst.to_string(),
            details: Some(reason.to_string()),
        });

        Ok(())
    }

    /// Get all quarantined items
    pub fn quarantined_items(&self) -> Vec<&QuarantineItem> {
        self.items
            .iter()
            .filter(|i| i.status == QuarantineStatus::Quarantined)
            .collect()
    }

    pub fn count(&self) -> usize {
        self.items.len()
    }
}

impl Default for QuarantineManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quarantine_workflow() {
        let mut manager = QuarantineManager::new();

        let id = manager.quarantine(
            "/tmp/suspicious.exe",
            QuarantineItemType::File,
            "abc123def456",
            "analyst1",
            "Detected as malware by rule sigma-001",
            None,
        );

        assert_eq!(manager.quarantined_items().len(), 1);

        manager.release(&id, "team_lead", "False positive confirmed").unwrap();
        assert_eq!(manager.quarantined_items().len(), 0);
    }
}

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Case bundle exporter — packages all case data into a single
/// portable bundle for handoff, archival, or re-import.
pub struct BundleExporter;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseBundle {
    pub bundle_id: Uuid,
    pub bundle_version: String,
    pub created_at: DateTime<Utc>,
    pub case_id: Uuid,
    pub case_title: String,
    pub summary: String,
    pub events: Vec<Value>,
    pub evidence: Vec<BundleEvidence>,
    pub findings: Vec<BundleFinding>,
    pub timeline_entries: Vec<Value>,
    pub graph_snapshot: Option<Value>,
    pub notes: Vec<BundleNote>,
    pub integrity_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleEvidence {
    pub evidence_id: Uuid,
    pub name: String,
    pub hash_sha256: String,
    pub content_type: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleFinding {
    pub finding_id: Uuid,
    pub title: String,
    pub severity: u8,
    pub description: String,
    pub evidence_refs: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleNote {
    pub note_id: Uuid,
    pub author: String,
    pub content: String,
    pub created_at: DateTime<Utc>,
}

impl BundleExporter {
    pub fn new() -> Self {
        Self
    }

    /// Create a new empty bundle for a case
    pub fn create_bundle(&self, case_id: Uuid, title: &str, summary: &str) -> CaseBundle {
        CaseBundle {
            bundle_id: Uuid::new_v4(),
            bundle_version: "1.0.0".to_string(),
            created_at: Utc::now(),
            case_id,
            case_title: title.to_string(),
            summary: summary.to_string(),
            events: Vec::new(),
            evidence: Vec::new(),
            findings: Vec::new(),
            timeline_entries: Vec::new(),
            graph_snapshot: None,
            notes: Vec::new(),
            integrity_hash: String::new(),
        }
    }

    /// Serialize bundle to JSON string
    pub fn to_json(&self, bundle: &CaseBundle) -> crate::Result<String> {
        serde_json::to_string_pretty(bundle).map_err(crate::ExportError::Serialization)
    }

    /// Generate a manifest for the bundle
    pub fn generate_manifest(&self, bundle: &CaseBundle) -> Value {
        json!({
            "bundle_id": bundle.bundle_id.to_string(),
            "bundle_version": bundle.bundle_version,
            "created_at": bundle.created_at.to_rfc3339(),
            "case_id": bundle.case_id.to_string(),
            "case_title": bundle.case_title,
            "event_count": bundle.events.len(),
            "evidence_count": bundle.evidence.len(),
            "finding_count": bundle.findings.len(),
            "note_count": bundle.notes.len(),
            "has_graph_snapshot": bundle.graph_snapshot.is_some(),
            "integrity_hash": bundle.integrity_hash
        })
    }
}

impl Default for BundleExporter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bundle_creation() {
        let exporter = BundleExporter::new();
        let case_id = Uuid::new_v4();
        let bundle = exporter.create_bundle(case_id, "Test Case", "Test summary");

        assert_eq!(bundle.case_id, case_id);
        assert_eq!(bundle.case_title, "Test Case");

        let json = exporter.to_json(&bundle).unwrap();
        assert!(json.contains("Test Case"));
    }

    #[test]
    fn test_bundle_manifest() {
        let exporter = BundleExporter::new();
        let bundle = exporter.create_bundle(Uuid::new_v4(), "Test", "Summary");
        let manifest = exporter.generate_manifest(&bundle);

        assert_eq!(manifest["event_count"], 0);
        assert_eq!(manifest["case_title"], "Test");
    }
}

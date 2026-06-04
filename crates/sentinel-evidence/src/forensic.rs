use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Forensic evidence handler — provides forensic-grade evidence collection
/// with chain of custody, tamper detection, and legal admissibility support.
pub struct ForensicCollector;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicArtifact {
    pub artifact_id: Uuid,
    pub name: String,
    pub artifact_type: ArtifactType,
    pub source_host: String,
    pub collection_time: DateTime<Utc>,
    pub collected_by: String,
    pub collection_method: String,
    pub hash_md5: String,
    pub hash_sha256: String,
    pub size_bytes: u64,
    pub description: String,
    pub custody_chain: Vec<CustodyEntry>,
    pub tags: Vec<String>,
    pub is_volatile: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactType {
    MemoryDump,
    DiskImage,
    LogFile,
    RegistryHive,
    NetworkCapture,
    ProcessDump,
    FileArtifact,
    ConfigSnapshot,
    TimelineExport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyEntry {
    pub timestamp: DateTime<Utc>,
    pub action: CustodyAction,
    pub performed_by: String,
    pub notes: Option<String>,
    pub verification_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CustodyAction {
    Collected,
    Transferred,
    Analyzed,
    Exported,
    Archived,
    Verified,
}

impl ForensicCollector {
    pub fn new() -> Self {
        Self
    }

    /// Create a new forensic artifact record
    pub fn create_artifact(
        &self,
        name: &str,
        artifact_type: ArtifactType,
        source_host: &str,
        collected_by: &str,
        collection_method: &str,
        hash_sha256: &str,
        size_bytes: u64,
    ) -> ForensicArtifact {
        ForensicArtifact {
            artifact_id: Uuid::new_v4(),
            name: name.to_string(),
            is_volatile: matches!(artifact_type, ArtifactType::MemoryDump | ArtifactType::ProcessDump),
            artifact_type,
            source_host: source_host.to_string(),
            collection_time: Utc::now(),
            collected_by: collected_by.to_string(),
            collection_method: collection_method.to_string(),
            hash_md5: String::new(),
            hash_sha256: hash_sha256.to_string(),
            size_bytes,
            description: String::new(),
            custody_chain: vec![CustodyEntry {
                timestamp: Utc::now(),
                action: CustodyAction::Collected,
                performed_by: collected_by.to_string(),
                notes: Some(format!("Collected via {} from {}", collection_method, source_host)),
                verification_hash: Some(hash_sha256.to_string()),
            }],
            tags: Vec::new(),
        }
    }

    /// Add a custody chain entry
    pub fn record_custody(
        &self,
        artifact: &mut ForensicArtifact,
        action: CustodyAction,
        performed_by: &str,
        notes: Option<&str>,
    ) {
        artifact.custody_chain.push(CustodyEntry {
            timestamp: Utc::now(),
            action,
            performed_by: performed_by.to_string(),
            notes: notes.map(|s| s.to_string()),
            verification_hash: Some(artifact.hash_sha256.clone()),
        });
    }

    /// Verify artifact integrity
    pub fn verify_integrity(&self, artifact: &ForensicArtifact, current_hash: &str) -> bool {
        artifact.hash_sha256 == current_hash
    }

    /// Generate a custody chain report
    pub fn custody_report(&self, artifact: &ForensicArtifact) -> String {
        let mut report = format!(
            "Chain of Custody Report\n\
             =======================\n\
             Artifact: {} ({})\n\
             Type: {:?}\n\
             Source: {}\n\
             SHA-256: {}\n\
             Size: {} bytes\n\n\
             Custody Chain:\n",
            artifact.name,
            artifact.artifact_id,
            artifact.artifact_type,
            artifact.source_host,
            artifact.hash_sha256,
            artifact.size_bytes,
        );

        for (i, entry) in artifact.custody_chain.iter().enumerate() {
            report.push_str(&format!(
                "  {}. [{}] {:?} by {}\n",
                i + 1,
                entry.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
                entry.action,
                entry.performed_by,
            ));
            if let Some(ref notes) = entry.notes {
                report.push_str(&format!("     Notes: {}\n", notes));
            }
        }

        report
    }
}

impl Default for ForensicCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_forensic_artifact_creation() {
        let collector = ForensicCollector::new();
        let mut artifact = collector.create_artifact(
            "memory_dump_dc01.raw",
            ArtifactType::MemoryDump,
            "DC01",
            "analyst1",
            "winpmem",
            "abcdef1234567890",
            1024 * 1024 * 512,
        );

        assert!(artifact.is_volatile);
        assert_eq!(artifact.custody_chain.len(), 1);

        collector.record_custody(
            &mut artifact,
            CustodyAction::Analyzed,
            "forensic_team",
            Some("Volatility analysis completed"),
        );

        assert_eq!(artifact.custody_chain.len(), 2);
        assert!(collector.verify_integrity(&artifact, "abcdef1234567890"));
    }

    #[test]
    fn test_custody_report() {
        let collector = ForensicCollector::new();
        let artifact = collector.create_artifact(
            "test.pcap",
            ArtifactType::NetworkCapture,
            "fw01",
            "analyst",
            "tcpdump",
            "hash123",
            1024,
        );

        let report = collector.custody_report(&artifact);
        assert!(report.contains("Chain of Custody Report"));
        assert!(report.contains("test.pcap"));
    }
}

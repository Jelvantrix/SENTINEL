use crate::{EvidenceError, Result};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The evidence vault — append-only, tamper-evident artifact storage.
/// Implements the evidence write path from Part XIII.
pub struct EvidenceVault {
    vault_path: PathBuf,
}

impl EvidenceVault {
    pub fn new(vault_path: &Path) -> Result<Self> {
        std::fs::create_dir_all(vault_path)?;
        Ok(Self {
            vault_path: vault_path.to_path_buf(),
        })
    }

    /// Store an artifact in the vault. Returns (evidence_id, sha256_hash).
    pub fn store_artifact(&self, data: &[u8], artifact_type: &str) -> Result<(Uuid, String)> {
        let evidence_id = Uuid::new_v4();
        let hash = compute_sha256(data);

        let artifact_dir = self.vault_path.join(evidence_id.to_string());
        std::fs::create_dir_all(&artifact_dir)?;

        let artifact_path = artifact_dir.join(format!("artifact.{}", artifact_type));
        std::fs::write(&artifact_path, data)?;

        let metadata = serde_json::json!({
            "evidence_id": evidence_id.to_string(),
            "artifact_type": artifact_type,
            "hash_sha256": hash,
            "size_bytes": data.len(),
            "stored_at": chrono::Utc::now().to_rfc3339(),
        });
        let meta_path = artifact_dir.join("metadata.json");
        std::fs::write(&meta_path, serde_json::to_string_pretty(&metadata).unwrap())?;

        Ok((evidence_id, hash))
    }

    /// Verify the integrity of a stored artifact
    pub fn verify_integrity(&self, evidence_id: &Uuid, expected_hash: &str) -> Result<bool> {
        let artifact_dir = self.vault_path.join(evidence_id.to_string());
        if !artifact_dir.exists() {
            return Err(EvidenceError::NotFound(evidence_id.to_string()));
        }

        let entries: Vec<_> = std::fs::read_dir(&artifact_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("artifact"))
            .collect();

        if let Some(entry) = entries.first() {
            let data = std::fs::read(entry.path())?;
            let actual_hash = compute_sha256(&data);
            Ok(actual_hash == expected_hash)
        } else {
            Err(EvidenceError::NotFound(format!(
                "Artifact file for {evidence_id}"
            )))
        }
    }
}

/// Compute SHA-256 hash of data
pub fn compute_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_store_and_verify() {
        let tmp = TempDir::new().unwrap();
        let vault = EvidenceVault::new(tmp.path()).unwrap();

        let data = b"This is test evidence data";
        let (eid, hash) = vault.store_artifact(data, "txt").unwrap();

        assert!(vault.verify_integrity(&eid, &hash).unwrap());
        assert!(!vault.verify_integrity(&eid, "wrong_hash").unwrap());
    }

    #[test]
    fn test_sha256() {
        let hash = compute_sha256(b"hello world");
        assert_eq!(
            hash,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }
}

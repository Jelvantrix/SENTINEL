use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub sqlite_path: PathBuf,
    pub evidence_vault_path: PathBuf,
    pub sample_data_dir: PathBuf,
}

impl Default for AppConfig {
    fn default() -> Self {
        let data_dir = PathBuf::from("sentinel-data");
        Self {
            sqlite_path: data_dir.join("sentinel.db"),
            evidence_vault_path: data_dir.join("evidence"),
            sample_data_dir: PathBuf::from("data/samples"),
            data_dir,
        }
    }
}

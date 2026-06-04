use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Top-level SENTINEL platform configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelConfig {
    pub data_dir: PathBuf,
    pub storage: StorageConfig,
    pub event_bus: EventBusConfig,
    pub logging: LoggingConfig,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./sentinel-data"),
            storage: StorageConfig::default(),
            event_bus: EventBusConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub sqlite_path: PathBuf,
    pub evidence_vault_path: PathBuf,
    pub max_hot_events: usize,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_path: PathBuf::from("./sentinel-data/sentinel.db"),
            evidence_vault_path: PathBuf::from("./sentinel-data/evidence"),
            max_hot_events: 100_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventBusConfig {
    pub channel_capacity: usize,
    pub max_subscribers: usize,
}

impl Default for EventBusConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 10_000,
            max_subscribers: 64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
    pub file: Option<PathBuf>,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            file: None,
        }
    }
}

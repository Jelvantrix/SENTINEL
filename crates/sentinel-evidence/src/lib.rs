pub mod chain;
pub mod integrity;
pub mod vault;
pub mod forensic;
pub mod notes;
pub mod tags;
pub mod crypto_audit;
pub mod self_integrity;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum EvidenceError {
    #[error("Storage error: {0}")]
    Storage(#[from] sentinel_storage::StorageError),

    #[error("Integrity violation: {0}")]
    IntegrityViolation(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Not found: {0}")]
    NotFound(String),
}

pub type Result<T> = std::result::Result<T, EvidenceError>;

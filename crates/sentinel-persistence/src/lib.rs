//! Persistence mechanisms and evasion techniques — for authorized red team testing.

pub mod persistence_techniques;
pub mod evasion;

use thiserror::Error;

/// Persistence errors.
#[derive(Error, Debug)]
pub enum PersistenceError {
    /// Execution error.
    #[error("Execution error: {0}")]
    Execution(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, PersistenceError>;

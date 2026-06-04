//! Secure sandbox environment — isolated analysis workspace with snapshot/rollback,
//! network isolation, and comprehensive activity monitoring.
//!
//! Provides a Tails-like isolated environment for malware analysis and forensic examination.

pub mod environment;
pub mod network_isolation;
pub mod activity_monitor;
pub mod snapshot;
pub mod malware_analyzer;

use thiserror::Error;

/// Errors for sandbox operations.
#[derive(Error, Debug)]
pub enum SandboxError {
    /// IO error.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    /// Configuration error.
    #[error("Configuration error: {0}")]
    Config(String),
    /// Sandbox execution error.
    #[error("Execution error: {0}")]
    Execution(String),
    /// Serialization error.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Result type for sandbox operations.
pub type Result<T> = std::result::Result<T, SandboxError>;

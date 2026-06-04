//! Advanced memory forensics — live acquisition, injection detection, rootkit detection, credential monitoring.

pub mod acquisition;
pub mod injection_detector;
pub mod credential_monitor;

use thiserror::Error;

/// Memory forensics errors.
#[derive(Error, Debug)]
pub enum MemoryError {
    /// Access denied.
    #[error("Access denied: {0}")]
    AccessDenied(String),
    /// Parse error.
    #[error("Parse error: {0}")]
    Parse(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, MemoryError>;

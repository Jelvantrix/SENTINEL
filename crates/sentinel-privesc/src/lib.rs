//! Privilege escalation engine — Linux and Windows escalation paths, GTFOBins, kernel exploits.

pub mod linux_privesc;
pub mod windows_privesc;

use thiserror::Error;

/// Priv esc errors.
#[derive(Error, Debug)]
pub enum PrivescError {
    /// Enumeration error.
    #[error("Enumeration error: {0}")]
    Enumeration(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, PrivescError>;

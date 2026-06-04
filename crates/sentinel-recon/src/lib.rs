//! Automated reconnaissance engine — subdomain enumeration, DNS analysis, port scanning,
//! technology detection, OSINT aggregation, and attack surface mapping.

pub mod subdomain;
pub mod dns_intel;
pub mod port_scanner;
pub mod tech_detect;
pub mod osint;

use thiserror::Error;

/// Reconnaissance errors.
#[derive(Error, Debug)]
pub enum ReconError {
    /// Network error.
    #[error("Network error: {0}")]
    Network(String),
    /// Parse error.
    #[error("Parse error: {0}")]
    Parse(String),
    /// Timeout.
    #[error("Timeout: {0}")]
    Timeout(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, ReconError>;

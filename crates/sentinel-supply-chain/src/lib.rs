//! Software supply chain security — SBOM analysis, dependency scanning, typosquatting detection.

pub mod sbom;
pub mod dependency_scanner;
pub mod typosquatting;

use thiserror::Error;

/// Supply chain errors.
#[derive(Error, Debug)]
pub enum SupplyChainError {
    /// Parse error.
    #[error("Parse error: {0}")]
    Parse(String),
    /// Vulnerability found.
    #[error("Vulnerability: {0}")]
    Vulnerability(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, SupplyChainError>;

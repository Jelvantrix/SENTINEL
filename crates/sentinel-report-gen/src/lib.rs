//! Professional penetration test report generation — CVSS scoring, compliance mapping, remediation.

pub mod pentest_report;
pub mod cvss;
pub mod compliance;

use thiserror::Error;

/// Report generation errors.
#[derive(Error, Debug)]
pub enum ReportError {
    /// Generation error.
    #[error("Generation error: {0}")]
    Generation(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, ReportError>;

//! Zero Trust verification engine — continuous authentication, micro-segmentation, device health.

pub mod access_engine;
pub mod micro_segmentation;
pub mod device_health;

use thiserror::Error;

/// Zero Trust errors.
#[derive(Error, Debug)]
pub enum ZeroTrustError {
    /// Policy violation.
    #[error("Policy violation: {0}")]
    PolicyViolation(String),
    /// Access denied.
    #[error("Access denied: {0}")]
    AccessDenied(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, ZeroTrustError>;

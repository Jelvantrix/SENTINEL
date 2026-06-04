//! Web application penetration testing — OWASP Top 10 scanner, auth testing, API security.

pub mod owasp_scanner;
pub mod auth_tester;
pub mod api_security;

use thiserror::Error;

/// Web app testing errors.
#[derive(Error, Debug)]
pub enum WebAppError {
    /// Request error.
    #[error("Request error: {0}")]
    Request(String),
    /// Parse error.
    #[error("Parse error: {0}")]
    Parse(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, WebAppError>;

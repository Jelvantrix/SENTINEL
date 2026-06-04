//! Deep Packet Inspection — protocol dissection, encrypted traffic analysis, covert channel detection.

pub mod protocol_dissector;
pub mod encrypted_traffic;
pub mod covert_channels;

use thiserror::Error;

/// DPI errors.
#[derive(Error, Debug)]
pub enum DpiError {
    /// Parse error.
    #[error("Parse error: {0}")]
    Parse(String),
    /// Protocol error.
    #[error("Protocol error: {0}")]
    Protocol(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, DpiError>;

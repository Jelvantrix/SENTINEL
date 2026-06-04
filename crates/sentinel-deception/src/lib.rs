//! Deception layer — honeypot services, canary files/tokens, attacker profiling,
//! and active defense capabilities for the SENTINEL platform.
//!
//! When an attacker interacts with any deception asset, SENTINEL captures their
//! complete fingerprint: IP, geolocation, tools, TTPs, and full activity timeline.

pub mod honeypot;
pub mod canary;
pub mod attacker_profile;
pub mod fingerprint;
pub mod decoy_credentials;
pub mod network_trap;
pub mod geo;
pub mod deception_orchestrator;

use thiserror::Error;

/// Errors for the deception layer.
#[derive(Error, Debug)]
pub enum DeceptionError {
    /// IO error.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    /// Configuration error.
    #[error("Configuration error: {0}")]
    Config(String),
    /// Network error.
    #[error("Network error: {0}")]
    Network(String),
    /// Serialization error.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Result type for deception operations.
pub type Result<T> = std::result::Result<T, DeceptionError>;

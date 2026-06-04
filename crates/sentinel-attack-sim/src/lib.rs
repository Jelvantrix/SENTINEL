//! Red team automation — adversary emulation, attack path analysis, and defense validation.

pub mod adversary_emulation;
pub mod attack_path;
pub mod defense_validation;

use thiserror::Error;

/// Attack simulation errors.
#[derive(Error, Debug)]
pub enum SimError {
    /// Simulation error.
    #[error("Simulation error: {0}")]
    Simulation(String),
    /// Config error.
    #[error("Config error: {0}")]
    Config(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, SimError>;

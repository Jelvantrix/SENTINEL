//! Self-healing autonomous defense — automatic containment, self-repair, adaptive firewall, kill chain disruption.

pub mod containment;
pub mod self_healing;
pub mod adaptive_firewall;
pub mod kill_chain;

use thiserror::Error;

/// Autonomous defense errors.
#[derive(Error, Debug)]
pub enum AutonomousError {
    /// Action failed.
    #[error("Action failed: {0}")]
    ActionFailed(String),
    /// Policy error.
    #[error("Policy error: {0}")]
    Policy(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, AutonomousError>;

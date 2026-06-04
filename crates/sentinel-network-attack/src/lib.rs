//! Network penetration testing — ARP, MITM, VLAN, DNS, wireless, IPv6 attack vectors.

pub mod network_attacks;
pub mod wireless;

use thiserror::Error;

/// Network attack errors.
#[derive(Error, Debug)]
pub enum NetworkAttackError {
    /// Network error.
    #[error("Network error: {0}")]
    Network(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, NetworkAttackError>;

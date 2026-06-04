//! Social engineering framework — phishing simulation, credential harvesting, pretexting.
//! For authorized security awareness testing only.

pub mod phishing;
pub mod pretexting;

use thiserror::Error;

/// Social engineering errors.
#[derive(Error, Debug)]
pub enum SocialError {
    /// Campaign error.
    #[error("Campaign error: {0}")]
    Campaign(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, SocialError>;

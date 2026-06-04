//! Cryptographic attack engine — hash analysis, cipher attacks, password auditing.

pub mod hash_analysis;
pub mod cipher_attacks;
pub mod password_audit;

use thiserror::Error;

/// Crypto attack errors.
#[derive(Error, Debug)]
pub enum CryptoError {
    /// Analysis error.
    #[error("Analysis error: {0}")]
    Analysis(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, CryptoError>;

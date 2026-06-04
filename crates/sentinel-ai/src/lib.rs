//! Local AI/ML engine for SENTINEL — anomaly detection, malware classification,
//! attack prediction, NLP log analysis, and automatic rule generation.
//! All models run locally, zero cloud dependencies.

pub mod anomaly;
pub mod malware_classifier;
pub mod attack_predictor;
pub mod nlp;
pub mod auto_rules;

use thiserror::Error;

/// AI engine errors.
#[derive(Error, Debug)]
pub enum AiError {
    /// Model error.
    #[error("Model error: {0}")]
    Model(String),
    /// Data error.
    #[error("Data error: {0}")]
    Data(String),
    /// Insufficient training data.
    #[error("Insufficient data: need {needed}, have {have}")]
    InsufficientData { needed: usize, have: usize },
}

/// Result type for AI operations.
pub type Result<T> = std::result::Result<T, AiError>;

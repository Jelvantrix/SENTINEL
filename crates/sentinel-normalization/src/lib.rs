pub mod normalizer;
pub mod parsers;

pub use normalizer::Normalizer;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum NormalizationError {
    #[error("Parse error: {0}")]
    Parse(String),

    #[error("Missing required field: {0}")]
    MissingField(String),

    #[error("Invalid timestamp format: {0}")]
    InvalidTimestamp(String),

    #[error("Unknown source type: {0}")]
    UnknownSource(String),
}

pub type Result<T> = std::result::Result<T, NormalizationError>;

pub mod scorer;
pub mod explainability;
pub mod aggregation;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum ScoringError {
    #[error("Invalid score parameters: {0}")]
    InvalidParams(String),
}

pub type Result<T> = std::result::Result<T, ScoringError>;

pub use scorer::ScoringEngine;

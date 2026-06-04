#![allow(unused_imports)]

pub mod detection;
pub mod types;
pub mod sigma;
pub mod policy;
pub mod simulation;
pub mod detectors;

pub use types::*;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum RuleError {
    #[error("Invalid rule: {0}")]
    Invalid(String),

    #[error("Rule evaluation error: {0}")]
    Evaluation(String),

    #[error("Parse error: {0}")]
    Parse(String),
}

pub type Result<T> = std::result::Result<T, RuleError>;

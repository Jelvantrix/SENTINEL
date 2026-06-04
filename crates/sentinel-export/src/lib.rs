pub mod report;
pub mod bundle;
pub mod storyline;
pub mod pdf;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum ExportError {
    #[error("Template error: {0}")]
    Template(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, ExportError>;

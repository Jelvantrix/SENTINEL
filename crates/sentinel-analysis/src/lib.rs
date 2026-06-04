//! Advanced intelligence analysis — hypothesis engine, temporal patterns, entity resolution,
//! campaign tracking, blast radius, counterfactual analysis, dwell time.

pub mod hypothesis;
pub mod temporal_patterns;
pub mod entity_resolution;
pub mod campaign;
pub mod blast_radius;
pub mod counterfactual;
pub mod dwell_time;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum AnalysisError {
    #[error("Analysis error: {0}")]
    Analysis(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Insufficient data: {0}")]
    InsufficientData(String),
}

pub type Result<T> = std::result::Result<T, AnalysisError>;

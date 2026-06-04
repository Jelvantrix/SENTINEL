pub mod behavior;
pub mod anomaly;
pub mod trust;
pub mod drift;
pub mod fingerprint;
pub mod adaptive;

pub use behavior::BaselineModel;
pub use anomaly::AnomalyDetector;
pub use trust::TrustEngine;
pub use drift::DriftDetector;
pub use fingerprint::BehaviorFingerprint;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum BaselineError {
    #[error("Insufficient data for baseline: {0}")]
    InsufficientData(String),
    #[error("Entity not found: {0}")]
    EntityNotFound(String),
    #[error("Model error: {0}")]
    ModelError(String),
}

pub type Result<T> = std::result::Result<T, BaselineError>;

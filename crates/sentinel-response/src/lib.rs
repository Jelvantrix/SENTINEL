pub mod orchestrator;
pub mod containment;
pub mod quarantine;
pub mod rollback;
pub mod hardening;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum ResponseError {
    #[error("Action not approved: {0}")]
    NotApproved(String),

    #[error("Action failed: {0}")]
    Failed(String),
}

pub type Result<T> = std::result::Result<T, ResponseError>;

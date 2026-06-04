pub mod correlator;
pub mod cross_host;
pub mod beaconing;
pub mod network_radar;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum CorrelationError {
    #[error("Rule error: {0}")]
    Rule(#[from] sentinel_rules::RuleError),

    #[error("Correlation failed: {0}")]
    Failed(String),
}

pub type Result<T> = std::result::Result<T, CorrelationError>;

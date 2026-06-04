pub mod model;
pub mod builder;
pub mod replay;
pub mod causality;
pub mod phases;

pub use model::*;
pub use builder::TimelineBuilder;
pub use replay::TemporalReplayEngine;
pub use causality::CausalityEngine;
pub use phases::PhaseDetector;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum TimelineError {
    #[error("Event not found: {0}")]
    EventNotFound(String),
    #[error("Invalid time range: {0}")]
    InvalidTimeRange(String),
    #[error("Replay error: {0}")]
    ReplayError(String),
}

pub type Result<T> = std::result::Result<T, TimelineError>;

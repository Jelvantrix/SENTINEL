use thiserror::Error;

#[derive(Error, Debug)]
pub enum SentinelError {
    #[error("Event bus error: {0}")]
    EventBus(String),

    #[error("Storage error: {0}")]
    Storage(#[from] sentinel_storage::StorageError),

    #[error("Graph error: {0}")]
    Graph(#[from] sentinel_graph::GraphError),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, SentinelError>;

pub mod ingestor;
pub mod pipeline;
pub mod csv_import;
pub mod evtx_import;
pub mod syslog_import;
pub mod zeek_import;
pub mod batch;

pub use ingestor::Ingestor;
pub use pipeline::IngestionPipeline;
pub use batch::BatchImporter;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum IngestionError {
    #[error("Source error: {0}")]
    Source(String),

    #[error("Parse error: {0}")]
    Parse(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Channel error: {0}")]
    Channel(String),
}

pub type Result<T> = std::result::Result<T, IngestionError>;

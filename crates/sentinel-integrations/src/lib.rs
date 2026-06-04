//! External integrations — OTLP ingestion, syslog server, Zeek deep,
//! Suricata, Velociraptor, osquery, STIX/TAXII, Splunk/ECS export.

pub mod otlp;
pub mod syslog_server;
pub mod zeek_deep;
pub mod suricata;
pub mod velociraptor;
pub mod osquery;
pub mod stix_taxii;
pub mod splunk_ecs;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum IntegrationError {
    #[error("Connection error: {0}")] Connection(String),
    #[error("Parse error: {0}")] Parse(String),
    #[error("IO error: {0}")] Io(#[from] std::io::Error),
    #[error("Format error: {0}")] Format(String),
}

pub type Result<T> = std::result::Result<T, IntegrationError>;

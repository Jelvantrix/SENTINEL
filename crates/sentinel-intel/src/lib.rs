//! Threat intelligence — IOC database, YARA engine, MITRE ATT&CK knowledge base,
//! TTP chain library, threat actor profiles, JA3/TLS fingerprinting, DGA detection,
//! hash reputation, and Threat Hunting Query Language (THQL).

pub mod ioc_db;
pub mod yara;
pub mod mitre_attack;
pub mod ttp_chains;
pub mod threat_actors;
pub mod ja3;
pub mod certificates;
pub mod dga_detector;
pub mod hash_reputation;
pub mod thql;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum IntelError {
    #[error("Parse error: {0}")]
    Parse(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Query error: {0}")]
    Query(String),

    #[error("Import error: {0}")]
    Import(String),
}

pub type Result<T> = std::result::Result<T, IntelError>;

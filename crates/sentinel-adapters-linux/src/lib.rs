pub mod procfs;
pub mod syslog;
pub mod inotify;
pub mod conntrack;
pub mod auditd;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum AdapterError {
    #[error("Read error: {0}")]
    Read(String),

    #[error("Parse error: {0}")]
    Parse(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, AdapterError>;

//! Deep forensic intelligence — parsers for disk, memory, browser, email,
//! USB, shellbag, jump list, recycle bin, and system artifacts.

pub mod mft;
pub mod vss;
pub mod browser;
pub mod email;
pub mod memory;
pub mod shellbag;
pub mod jumplist;
pub mod recycle_bin;
pub mod usb;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum ForensicError {
    #[error("Parse error: {0}")]
    Parse(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Artifact not found: {0}")]
    NotFound(String),

    #[error("Unsupported format: {0}")]
    UnsupportedFormat(String),
}

pub type Result<T> = std::result::Result<T, ForensicError>;

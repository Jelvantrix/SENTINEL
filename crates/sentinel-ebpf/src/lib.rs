//! eBPF-based kernel-level monitoring — deep syscall tracing, rootkit detection,
//! kernel network monitoring, and file access tracing.

pub mod syscall_tracer;
pub mod rootkit_detector;
pub mod kernel_network;

use thiserror::Error;

/// eBPF engine errors.
#[derive(Error, Debug)]
pub enum EbpfError {
    /// Kernel version incompatible.
    #[error("Kernel incompatible: {0}")]
    KernelIncompatible(String),
    /// Permission denied.
    #[error("Permission denied: {0}")]
    PermissionDenied(String),
    /// Program load error.
    #[error("Load error: {0}")]
    LoadError(String),
}

/// Result type.
pub type Result<T> = std::result::Result<T, EbpfError>;

//! Windows-specific adapters — ETW, registry, event log, WMI, task scheduler, services.

pub mod etw;
pub mod registry;
pub mod event_log;
pub mod wmi;
pub mod task_scheduler;
pub mod services;
pub mod amsi;
pub mod prefetch;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum WindowsAdapterError {
    #[error("Windows API error: {0}")] Api(String),
    #[error("Parse error: {0}")] Parse(String),
    #[error("Not supported on this platform")] NotSupported,
}

pub type Result<T> = std::result::Result<T, WindowsAdapterError>;

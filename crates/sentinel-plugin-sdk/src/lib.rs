pub mod api;
pub mod permissions;
pub mod registry;
pub mod sandbox;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum PluginError {
    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Plugin load error: {0}")]
    LoadError(String),

    #[error("Sandbox error: {0}")]
    SandboxError(String),
}

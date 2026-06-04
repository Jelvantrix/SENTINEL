use crate::api::Permission;
use crate::PluginError;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Plugin sandbox — enforces capability-based restrictions on plugin execution.
/// In production this would wrap WASM/WASI execution; here it provides the
/// permission enforcement layer and resource limits.
pub struct PluginSandbox {
    plugin_id: String,
    granted_capabilities: HashSet<Permission>,
    resource_limits: ResourceLimits,
    execution_log: Vec<SandboxAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub max_memory_bytes: u64,
    pub max_execution_time_ms: u64,
    pub max_file_reads: u32,
    pub max_network_calls: u32,
    pub allow_filesystem: bool,
    pub allow_network: bool,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 64 * 1024 * 1024, // 64 MB
            max_execution_time_ms: 30_000,       // 30 seconds
            max_file_reads: 100,
            max_network_calls: 0,
            allow_filesystem: false,
            allow_network: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxAction {
    pub action: String,
    pub allowed: bool,
    pub capability_required: Option<Permission>,
}

impl PluginSandbox {
    pub fn new(plugin_id: &str, capabilities: Vec<Permission>) -> Self {
        Self {
            plugin_id: plugin_id.to_string(),
            granted_capabilities: capabilities.into_iter().collect(),
            resource_limits: ResourceLimits::default(),
            execution_log: Vec::new(),
        }
    }

    pub fn with_limits(mut self, limits: ResourceLimits) -> Self {
        self.resource_limits = limits;
        self
    }

    /// Check if an action is allowed
    pub fn check_permission(&mut self, capability: &Permission) -> Result<(), PluginError> {
        let allowed = self.granted_capabilities.contains(capability);

        self.execution_log.push(SandboxAction {
            action: format!("{:?}", capability),
            allowed,
            capability_required: Some(capability.clone()),
        });

        if allowed {
            Ok(())
        } else {
            Err(PluginError::PermissionDenied(format!(
                "Plugin '{}' lacks capability: {:?}",
                self.plugin_id, capability
            )))
        }
    }

    /// Get resource limits
    pub fn limits(&self) -> &ResourceLimits {
        &self.resource_limits
    }

    /// Get the execution log
    pub fn execution_log(&self) -> &[SandboxAction] {
        &self.execution_log
    }

    /// Count of denied actions
    pub fn denied_count(&self) -> usize {
        self.execution_log.iter().filter(|a| !a.allowed).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_permissions() {
        let mut sandbox = PluginSandbox::new(
            "test-plugin",
            vec![Permission::ReadEvents, Permission::CreateAlerts],
        );

        assert!(sandbox.check_permission(&Permission::ReadEvents).is_ok());
        assert!(sandbox.check_permission(&Permission::CreateAlerts).is_ok());
        assert!(sandbox.check_permission(&Permission::AccessStorage).is_err());

        assert_eq!(sandbox.denied_count(), 1);
    }

    #[test]
    fn test_resource_limits() {
        let limits = ResourceLimits {
            max_memory_bytes: 32 * 1024 * 1024,
            max_execution_time_ms: 10_000,
            max_file_reads: 10,
            max_network_calls: 0,
            allow_filesystem: false,
            allow_network: false,
        };

        let sandbox = PluginSandbox::new("constrained-plugin", vec![])
            .with_limits(limits);

        assert_eq!(sandbox.limits().max_memory_bytes, 32 * 1024 * 1024);
        assert!(!sandbox.limits().allow_network);
    }
}

use crate::api::Permission;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Local plugin registry — manages installed plugins, their versions,
/// capabilities, and lifecycle.
pub struct ExtendedPluginRegistry {
    plugins: HashMap<String, ExtPluginManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtPluginManifest {
    pub plugin_id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub capabilities: Vec<Permission>,
    pub entry_point: String,
    pub installed_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub enabled: bool,
    pub sandbox_mode: SandboxMode,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    Strict,
    Relaxed,
    Native,
}

impl ExtendedPluginRegistry {
    pub fn new() -> Self {
        Self {
            plugins: HashMap::new(),
        }
    }

    /// Register a plugin
    pub fn register(&mut self, manifest: ExtPluginManifest) -> Result<(), String> {
        if self.plugins.contains_key(&manifest.plugin_id) {
            return Err(format!("Plugin '{}' already registered", manifest.plugin_id));
        }
        self.plugins.insert(manifest.plugin_id.clone(), manifest);
        Ok(())
    }

    /// Unregister a plugin
    pub fn unregister(&mut self, plugin_id: &str) -> Option<ExtPluginManifest> {
        self.plugins.remove(plugin_id)
    }

    /// Enable/disable a plugin
    pub fn set_enabled(&mut self, plugin_id: &str, enabled: bool) -> bool {
        if let Some(plugin) = self.plugins.get_mut(plugin_id) {
            plugin.enabled = enabled;
            true
        } else {
            false
        }
    }

    /// Get a plugin manifest
    pub fn get(&self, plugin_id: &str) -> Option<&ExtPluginManifest> {
        self.plugins.get(plugin_id)
    }

    /// List all registered plugins
    pub fn list(&self) -> Vec<&ExtPluginManifest> {
        self.plugins.values().collect()
    }

    /// List enabled plugins
    pub fn enabled_plugins(&self) -> Vec<&ExtPluginManifest> {
        self.plugins.values().filter(|p| p.enabled).collect()
    }

    /// Check if a plugin has a specific capability
    pub fn has_capability(&self, plugin_id: &str, capability: &Permission) -> bool {
        self.plugins
            .get(plugin_id)
            .map(|p| p.capabilities.contains(capability))
            .unwrap_or(false)
    }

    pub fn count(&self) -> usize {
        self.plugins.len()
    }
}

impl Default for ExtendedPluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_manifest(id: &str) -> ExtPluginManifest {
        ExtPluginManifest {
            plugin_id: id.to_string(),
            name: format!("Test Plugin {}", id),
            version: "1.0.0".to_string(),
            author: "test".to_string(),
            description: "A test plugin".to_string(),
            capabilities: vec![Permission::ReadEvents],
            entry_point: "plugin.wasm".to_string(),
            installed_at: Utc::now(),
            updated_at: Utc::now(),
            enabled: true,
            sandbox_mode: SandboxMode::Strict,
            dependencies: Vec::new(),
        }
    }

    #[test]
    fn test_plugin_registry() {
        let mut registry = ExtendedPluginRegistry::new();

        registry.register(make_manifest("plugin-001")).unwrap();
        assert_eq!(registry.count(), 1);

        assert!(registry.has_capability("plugin-001", &Permission::ReadEvents));
        assert!(!registry.has_capability("plugin-001", &Permission::AccessStorage));

        registry.set_enabled("plugin-001", false);
        assert!(registry.enabled_plugins().is_empty());
    }

    #[test]
    fn test_duplicate_registration() {
        let mut registry = ExtendedPluginRegistry::new();
        registry.register(make_manifest("plugin-001")).unwrap();
        assert!(registry.register(make_manifest("plugin-001")).is_err());
    }
}

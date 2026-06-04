use serde::{Deserialize, Serialize};

/// Plugin manifest — declared capabilities and metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub permissions: Vec<Permission>,
    pub entry_point: String,
}

/// Capability-based permissions for plugins
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    ReadEvents,
    ReadGraph,
    ReadCases,
    WriteNotes,
    CreateAlerts,
    AccessStorage,
    NetworkLocal,
}

/// Plugin registry for managing installed extensions
pub struct PluginRegistry {
    plugins: Vec<PluginManifest>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self {
            plugins: Vec::new(),
        }
    }

    pub fn register(&mut self, manifest: PluginManifest) {
        self.plugins.push(manifest);
    }

    pub fn list(&self) -> &[PluginManifest] {
        &self.plugins
    }

    pub fn count(&self) -> usize {
        self.plugins.len()
    }
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

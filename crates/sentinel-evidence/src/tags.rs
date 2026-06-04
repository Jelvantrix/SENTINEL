use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Tagging system — allows classification and organization of entities
/// with hierarchical tags, auto-tags, and tag-based queries.
pub struct TagManager {
    entity_tags: HashMap<Uuid, HashSet<String>>,
    tag_definitions: HashMap<String, TagDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TagDefinition {
    pub name: String,
    pub color: String,
    pub category: TagCategory,
    pub auto_apply_rules: Vec<AutoTagRule>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TagCategory {
    Severity,
    ThreatType,
    Status,
    Source,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoTagRule {
    pub field: String,
    pub pattern: String,
    pub description: String,
}

impl TagManager {
    pub fn new() -> Self {
        let mut manager = Self {
            entity_tags: HashMap::new(),
            tag_definitions: HashMap::new(),
        };
        manager.register_defaults();
        manager
    }

    fn register_defaults(&mut self) {
        let defaults = vec![
            ("critical", "#ff0000", TagCategory::Severity),
            ("high", "#ff6600", TagCategory::Severity),
            ("medium", "#ffcc00", TagCategory::Severity),
            ("low", "#00cc00", TagCategory::Severity),
            ("malware", "#cc0000", TagCategory::ThreatType),
            ("phishing", "#ff3366", TagCategory::ThreatType),
            ("lateral-movement", "#9900cc", TagCategory::ThreatType),
            ("exfiltration", "#cc6600", TagCategory::ThreatType),
            ("new", "#3366ff", TagCategory::Status),
            ("investigating", "#ff9900", TagCategory::Status),
            ("resolved", "#00cc66", TagCategory::Status),
            ("false-positive", "#999999", TagCategory::Status),
        ];

        for (name, color, category) in defaults {
            self.tag_definitions.insert(
                name.to_string(),
                TagDefinition {
                    name: name.to_string(),
                    color: color.to_string(),
                    category,
                    auto_apply_rules: Vec::new(),
                    created_at: Utc::now(),
                },
            );
        }
    }

    /// Tag an entity
    pub fn tag(&mut self, entity_id: Uuid, tag: &str) {
        self.entity_tags
            .entry(entity_id)
            .or_default()
            .insert(tag.to_string());
    }

    /// Remove a tag from an entity
    pub fn untag(&mut self, entity_id: &Uuid, tag: &str) -> bool {
        self.entity_tags
            .get_mut(entity_id)
            .map(|tags| tags.remove(tag))
            .unwrap_or(false)
    }

    /// Get all tags for an entity
    pub fn tags_for(&self, entity_id: &Uuid) -> Vec<&str> {
        self.entity_tags
            .get(entity_id)
            .map(|tags| tags.iter().map(|s| s.as_str()).collect())
            .unwrap_or_default()
    }

    /// Find all entities with a specific tag
    pub fn entities_with_tag(&self, tag: &str) -> Vec<Uuid> {
        self.entity_tags
            .iter()
            .filter(|(_, tags)| tags.contains(tag))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Register a custom tag definition
    pub fn define_tag(&mut self, name: &str, color: &str, category: TagCategory) {
        self.tag_definitions.insert(
            name.to_string(),
            TagDefinition {
                name: name.to_string(),
                color: color.to_string(),
                category,
                auto_apply_rules: Vec::new(),
                created_at: Utc::now(),
            },
        );
    }

    /// Get tag definition
    pub fn get_definition(&self, tag: &str) -> Option<&TagDefinition> {
        self.tag_definitions.get(tag)
    }

    /// List all defined tags
    pub fn all_definitions(&self) -> Vec<&TagDefinition> {
        self.tag_definitions.values().collect()
    }
}

impl Default for TagManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tagging() {
        let mut manager = TagManager::new();
        let event_id = Uuid::new_v4();

        manager.tag(event_id, "critical");
        manager.tag(event_id, "malware");

        let tags = manager.tags_for(&event_id);
        assert_eq!(tags.len(), 2);
        assert!(tags.contains(&"critical"));

        manager.untag(&event_id, "malware");
        assert_eq!(manager.tags_for(&event_id).len(), 1);
    }

    #[test]
    fn test_entities_with_tag() {
        let mut manager = TagManager::new();
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();

        manager.tag(id1, "critical");
        manager.tag(id2, "critical");

        let entities = manager.entities_with_tag("critical");
        assert_eq!(entities.len(), 2);
    }

    #[test]
    fn test_default_tags() {
        let manager = TagManager::new();
        assert!(manager.get_definition("critical").is_some());
        assert!(manager.get_definition("malware").is_some());
    }
}

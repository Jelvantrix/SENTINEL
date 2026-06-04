//! Micro-segmentation — define fine-grained network zones and access controls.

use serde::{Deserialize, Serialize};

/// Network segment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSegment {
    /// Segment name.
    pub name: String,
    /// CIDR range.
    pub cidr: String,
    /// Trust level (0-10).
    pub trust_level: u8,
    /// Allowed communication targets.
    pub allowed_targets: Vec<String>,
    /// Blocked communication targets.
    pub blocked_targets: Vec<String>,
}

/// Segment communication rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentRule {
    /// Source segment.
    pub from: String,
    /// Destination segment.
    pub to: String,
    /// Allowed ports.
    pub allowed_ports: Vec<u16>,
    /// Action.
    pub action: SegmentAction,
}

/// Actions for segment rules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SegmentAction { Allow, Deny, Monitor }

/// Check if communication between segments is allowed.
pub fn check_segment_access(rules: &[SegmentRule], from: &str, to: &str, port: u16) -> SegmentAction {
    for rule in rules {
        if rule.from == from && rule.to == to {
            if rule.allowed_ports.is_empty() || rule.allowed_ports.contains(&port) {
                return rule.action.clone();
            }
        }
    }
    SegmentAction::Deny // Default deny
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_segment_access() {
        let rules = vec![
            SegmentRule { from: "web".into(), to: "app".into(), allowed_ports: vec![8080], action: SegmentAction::Allow },
            SegmentRule { from: "app".into(), to: "db".into(), allowed_ports: vec![5432], action: SegmentAction::Allow },
        ];
        assert_eq!(check_segment_access(&rules, "web", "app", 8080), SegmentAction::Allow);
        assert_eq!(check_segment_access(&rules, "web", "db", 5432), SegmentAction::Deny);
    }
}

//! Least privilege analysis.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegeAudit {
    pub entity: String, pub entity_type: String,
    pub current_privileges: Vec<String>,
    pub recommended_privileges: Vec<String>,
    pub excessive_privileges: Vec<String>,
    pub blast_radius_if_compromised: f64,
}

pub struct LeastPrivilegeAnalyzer;

impl LeastPrivilegeAnalyzer {
    pub fn new() -> Self { Self }
    pub fn audit_user(&self, username: &str, groups: &[String], _accessed_resources: &[String]) -> PrivilegeAudit {
        let excessive: Vec<String> = groups.iter()
            .filter(|g| ["root", "wheel", "sudo", "admin", "domain admins"].contains(&g.to_lowercase().as_str()))
            .cloned().collect();
        PrivilegeAudit {
            entity: username.to_string(), entity_type: "user".to_string(),
            current_privileges: groups.to_vec(),
            recommended_privileges: groups.iter().filter(|g| !excessive.contains(g)).cloned().collect(),
            excessive_privileges: excessive.clone(),
            blast_radius_if_compromised: excessive.len() as f64 * 25.0,
        }
    }
}

impl Default for LeastPrivilegeAnalyzer { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_privilege_audit() {
        let analyzer = LeastPrivilegeAnalyzer::new();
        let audit = analyzer.audit_user("testuser", &["users".to_string(), "sudo".to_string()], &[]);
        assert_eq!(audit.excessive_privileges, vec!["sudo".to_string()]);
    }
}

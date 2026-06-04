use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// An identity record — any principal: user, service account, API key, etc.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub identity_id: Uuid,
    pub principal_name: String,
    pub principal_type: PrincipalType,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub authentication_mechanisms: Vec<String>,
    pub privilege_groups: Vec<String>,
    pub effective_rights: Vec<String>,
    pub last_authenticated: Option<DateTime<Utc>>,
    pub risk_score: f64,
    pub trust_score: f64,
    pub is_service_account: bool,
    pub is_privileged: bool,
    pub mfa_status: MfaStatus,
    pub associated_assets: Vec<Uuid>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalType {
    User,
    ServiceAccount,
    ApiKey,
    Certificate,
    Token,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MfaStatus {
    Enabled,
    Disabled,
    Unknown,
}

impl Identity {
    pub fn new(principal_name: &str, principal_type: PrincipalType) -> Self {
        Self {
            identity_id: Uuid::new_v4(),
            principal_name: principal_name.to_string(),
            principal_type,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            authentication_mechanisms: Vec::new(),
            privilege_groups: Vec::new(),
            effective_rights: Vec::new(),
            last_authenticated: None,
            risk_score: 0.0,
            trust_score: 100.0,
            is_service_account: false,
            is_privileged: false,
            mfa_status: MfaStatus::Unknown,
            associated_assets: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub fn record_authentication(&mut self, mechanism: &str) {
        self.last_authenticated = Some(Utc::now());
        if !self.authentication_mechanisms.contains(&mechanism.to_string()) {
            self.authentication_mechanisms.push(mechanism.to_string());
        }
        self.updated_at = Utc::now();
    }

    pub fn add_privilege_group(&mut self, group: &str) {
        if !self.privilege_groups.contains(&group.to_string()) {
            self.privilege_groups.push(group.to_string());
            self.is_privileged = self.privilege_groups.iter().any(|g| {
                ["root", "admin", "administrators", "sudo", "wheel", "domain admins"]
                    .contains(&g.to_lowercase().as_str())
            });
        }
        self.updated_at = Utc::now();
    }

    pub fn associate_asset(&mut self, asset_id: Uuid) {
        if !self.associated_assets.contains(&asset_id) {
            self.associated_assets.push(asset_id);
        }
        self.updated_at = Utc::now();
    }
}

/// Identity store — manages the collection of known identities
pub struct IdentityStore {
    identities: HashMap<Uuid, Identity>,
    by_name: HashMap<String, Uuid>,
}

impl IdentityStore {
    pub fn new() -> Self {
        Self {
            identities: HashMap::new(),
            by_name: HashMap::new(),
        }
    }

    pub fn add(&mut self, identity: Identity) -> Uuid {
        let id = identity.identity_id;
        self.by_name.insert(identity.principal_name.clone(), id);
        self.identities.insert(id, identity);
        id
    }

    pub fn get(&self, id: &Uuid) -> Option<&Identity> {
        self.identities.get(id)
    }

    pub fn get_mut(&mut self, id: &Uuid) -> Option<&mut Identity> {
        self.identities.get_mut(id)
    }

    pub fn find_by_name(&self, name: &str) -> Option<&Identity> {
        self.by_name.get(name).and_then(|id| self.identities.get(id))
    }

    pub fn find_or_create(&mut self, name: &str, principal_type: PrincipalType) -> Uuid {
        if let Some(id) = self.by_name.get(name) {
            *id
        } else {
            let identity = Identity::new(name, principal_type);
            self.add(identity)
        }
    }

    pub fn all(&self) -> impl Iterator<Item = &Identity> {
        self.identities.values()
    }

    pub fn count(&self) -> usize {
        self.identities.len()
    }

    pub fn privileged_identities(&self) -> Vec<&Identity> {
        self.identities.values().filter(|i| i.is_privileged).collect()
    }

    pub fn service_accounts(&self) -> Vec<&Identity> {
        self.identities.values().filter(|i| i.is_service_account).collect()
    }
}

impl Default for IdentityStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_creation() {
        let mut identity = Identity::new("admin", PrincipalType::User);
        assert_eq!(identity.principal_name, "admin");
        assert!(!identity.is_privileged);

        identity.add_privilege_group("sudo");
        assert!(identity.is_privileged);
    }

    #[test]
    fn test_identity_store() {
        let mut store = IdentityStore::new();
        let id = store.find_or_create("root", PrincipalType::User);
        let id2 = store.find_or_create("root", PrincipalType::User);
        assert_eq!(id, id2);
        assert_eq!(store.count(), 1);
    }

    #[test]
    fn test_authentication_recording() {
        let mut identity = Identity::new("user1", PrincipalType::User);
        identity.record_authentication("ssh-key");
        assert!(identity.last_authenticated.is_some());
        assert!(identity.authentication_mechanisms.contains(&"ssh-key".to_string()));
    }
}

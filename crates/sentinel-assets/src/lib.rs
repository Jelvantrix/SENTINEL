use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// An asset record — any computing endpoint: host, server, workstation, IoT device
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub asset_id: Uuid,
    pub hostname: String,
    pub ip_addresses: Vec<String>,
    pub os_type: OsType,
    pub os_version: Option<String>,
    pub asset_type: AssetType,
    pub criticality: AssetCriticality,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub trust_score: f64,
    pub risk_score: f64,
    pub services: Vec<ServiceInfo>,
    pub open_ports: Vec<PortInfo>,
    pub installed_software: Vec<SoftwareInfo>,
    pub associated_identities: Vec<Uuid>,
    pub network_zone: Option<String>,
    pub tags: Vec<String>,
    pub notes: Vec<AssetNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OsType {
    Linux,
    Windows,
    Macos,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetType {
    Workstation,
    Server,
    NetworkDevice,
    IoT,
    Mobile,
    Virtual,
    Container,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum AssetCriticality {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub status: ServiceStatus,
    pub port: Option<u16>,
    pub binary_path: Option<String>,
    pub user: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServiceStatus {
    Running,
    Stopped,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub protocol: String,
    pub service: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareInfo {
    pub name: String,
    pub version: Option<String>,
    pub vendor: Option<String>,
    pub install_date: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetNote {
    pub note_id: Uuid,
    pub content: String,
    pub author: String,
    pub created_at: DateTime<Utc>,
}

impl Asset {
    pub fn new(hostname: &str, os_type: OsType) -> Self {
        Self {
            asset_id: Uuid::new_v4(),
            hostname: hostname.to_string(),
            ip_addresses: Vec::new(),
            os_type,
            os_version: None,
            asset_type: AssetType::Unknown,
            criticality: AssetCriticality::Medium,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            trust_score: 100.0,
            risk_score: 0.0,
            services: Vec::new(),
            open_ports: Vec::new(),
            installed_software: Vec::new(),
            associated_identities: Vec::new(),
            network_zone: None,
            tags: Vec::new(),
            notes: Vec::new(),
        }
    }

    pub fn add_ip(&mut self, ip: &str) {
        if !self.ip_addresses.contains(&ip.to_string()) {
            self.ip_addresses.push(ip.to_string());
        }
    }

    pub fn add_service(&mut self, service: ServiceInfo) {
        self.services.push(service);
    }

    pub fn add_note(&mut self, content: &str, author: &str) {
        self.notes.push(AssetNote {
            note_id: Uuid::new_v4(),
            content: content.to_string(),
            author: author.to_string(),
            created_at: Utc::now(),
        });
    }

    pub fn associate_identity(&mut self, identity_id: Uuid) {
        if !self.associated_identities.contains(&identity_id) {
            self.associated_identities.push(identity_id);
        }
    }

    pub fn touch(&mut self) {
        self.last_seen = Utc::now();
    }
}

/// Asset store — manages all known assets
pub struct AssetStore {
    assets: HashMap<Uuid, Asset>,
    by_hostname: HashMap<String, Uuid>,
    by_ip: HashMap<String, Uuid>,
}

impl AssetStore {
    pub fn new() -> Self {
        Self {
            assets: HashMap::new(),
            by_hostname: HashMap::new(),
            by_ip: HashMap::new(),
        }
    }

    pub fn add(&mut self, asset: Asset) -> Uuid {
        let id = asset.asset_id;
        self.by_hostname.insert(asset.hostname.clone(), id);
        for ip in &asset.ip_addresses {
            self.by_ip.insert(ip.clone(), id);
        }
        self.assets.insert(id, asset);
        id
    }

    pub fn get(&self, id: &Uuid) -> Option<&Asset> {
        self.assets.get(id)
    }

    pub fn get_mut(&mut self, id: &Uuid) -> Option<&mut Asset> {
        self.assets.get_mut(id)
    }

    pub fn find_by_hostname(&self, hostname: &str) -> Option<&Asset> {
        self.by_hostname.get(hostname).and_then(|id| self.assets.get(id))
    }

    pub fn find_by_ip(&self, ip: &str) -> Option<&Asset> {
        self.by_ip.get(ip).and_then(|id| self.assets.get(id))
    }

    pub fn find_or_create(&mut self, hostname: &str, os_type: OsType) -> Uuid {
        if let Some(id) = self.by_hostname.get(hostname) {
            if let Some(asset) = self.assets.get_mut(id) {
                asset.touch();
            }
            *id
        } else {
            let asset = Asset::new(hostname, os_type);
            self.add(asset)
        }
    }

    pub fn all(&self) -> impl Iterator<Item = &Asset> {
        self.assets.values()
    }

    pub fn count(&self) -> usize {
        self.assets.len()
    }

    pub fn high_risk_assets(&self, threshold: f64) -> Vec<&Asset> {
        self.assets.values().filter(|a| a.risk_score >= threshold).collect()
    }

    pub fn critical_assets(&self) -> Vec<&Asset> {
        self.assets
            .values()
            .filter(|a| a.criticality == AssetCriticality::Critical)
            .collect()
    }
}

impl Default for AssetStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_asset_creation() {
        let mut asset = Asset::new("webserver01", OsType::Linux);
        asset.add_ip("192.168.1.10");
        asset.add_service(ServiceInfo {
            name: "nginx".to_string(),
            status: ServiceStatus::Running,
            port: Some(443),
            binary_path: Some("/usr/sbin/nginx".to_string()),
            user: Some("www-data".to_string()),
        });

        assert_eq!(asset.hostname, "webserver01");
        assert_eq!(asset.ip_addresses.len(), 1);
        assert_eq!(asset.services.len(), 1);
    }

    #[test]
    fn test_asset_store() {
        let mut store = AssetStore::new();
        let id = store.find_or_create("host1", OsType::Linux);
        let id2 = store.find_or_create("host1", OsType::Linux);
        assert_eq!(id, id2);
        assert_eq!(store.count(), 1);
    }

    #[test]
    fn test_asset_lookup() {
        let mut store = AssetStore::new();
        let mut asset = Asset::new("dc01", OsType::Windows);
        asset.add_ip("10.0.0.1");
        asset.criticality = AssetCriticality::Critical;
        store.add(asset);

        assert!(store.find_by_hostname("dc01").is_some());
        assert!(store.find_by_ip("10.0.0.1").is_some());
        assert_eq!(store.critical_assets().len(), 1);
    }
}

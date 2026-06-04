use chrono::{DateTime, Utc, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// 30-day rolling behavior model per entity (asset or identity).
/// Tracks: process execution patterns, network destinations,
/// file access patterns, authentication patterns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineModel {
    pub entity_id: Uuid,
    pub entity_type: BaselineEntityType,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub observation_days: u32,
    pub process_baseline: ProcessBaseline,
    pub network_baseline: NetworkBaseline,
    pub file_baseline: FileBaseline,
    pub auth_baseline: AuthBaseline,
    pub hourly_activity: [u32; 24],
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum BaselineEntityType {
    Asset,
    Identity,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessBaseline {
    /// Executables seen and their execution counts
    pub known_executables: HashMap<String, u64>,
    /// Parent-child relationships observed
    pub known_parent_child: HashMap<String, Vec<String>>,
    /// Users that run each executable
    pub executable_users: HashMap<String, Vec<String>>,
    /// Average processes per hour
    pub avg_processes_per_hour: f64,
    /// Max processes per hour (used for anomaly threshold)
    pub max_processes_per_hour: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkBaseline {
    /// Known destination IPs and connection counts
    pub known_destinations: HashMap<String, u64>,
    /// Known destination ports and their protocols
    pub known_ports: HashMap<u16, u64>,
    /// Known DNS queries
    pub known_dns_queries: HashMap<String, u64>,
    /// Average bytes per hour (outbound)
    pub avg_bytes_out_per_hour: f64,
    /// Average connections per hour
    pub avg_connections_per_hour: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FileBaseline {
    /// Known file paths accessed
    pub known_paths: HashMap<String, u64>,
    /// Known file operations per path
    pub path_operations: HashMap<String, Vec<String>>,
    /// Average file operations per hour
    pub avg_file_ops_per_hour: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthBaseline {
    /// Known login sources (IPs or hostnames)
    pub known_sources: HashMap<String, u64>,
    /// Known login times (hour of day)
    pub login_hours: [u32; 24],
    /// Known authentication methods
    pub known_methods: HashMap<String, u64>,
    /// Average logins per day
    pub avg_logins_per_day: f64,
}

impl BaselineModel {
    pub fn new(entity_id: Uuid, entity_type: BaselineEntityType) -> Self {
        Self {
            entity_id,
            entity_type,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            observation_days: 0,
            process_baseline: ProcessBaseline::default(),
            network_baseline: NetworkBaseline::default(),
            file_baseline: FileBaseline::default(),
            auth_baseline: AuthBaseline::default(),
            hourly_activity: [0; 24],
        }
    }

    /// Record a process execution observation
    pub fn observe_process(&mut self, executable: &str, parent: Option<&str>, user: &str, timestamp: DateTime<Utc>) {
        *self.process_baseline.known_executables
            .entry(executable.to_string())
            .or_insert(0) += 1;

        if let Some(parent_exe) = parent {
            self.process_baseline.known_parent_child
                .entry(parent_exe.to_string())
                .or_default()
                .push(executable.to_string());
        }

        self.process_baseline.executable_users
            .entry(executable.to_string())
            .or_default()
            .push(user.to_string());

        let hour = timestamp.hour() as usize;
        self.hourly_activity[hour] += 1;
        self.updated_at = Utc::now();
    }

    /// Record a network connection observation
    pub fn observe_connection(&mut self, dst_ip: &str, dst_port: u16, dns: Option<&str>) {
        *self.network_baseline.known_destinations
            .entry(dst_ip.to_string())
            .or_insert(0) += 1;

        *self.network_baseline.known_ports
            .entry(dst_port)
            .or_insert(0) += 1;

        if let Some(hostname) = dns {
            *self.network_baseline.known_dns_queries
                .entry(hostname.to_string())
                .or_insert(0) += 1;
        }

        self.updated_at = Utc::now();
    }

    /// Record a file operation observation
    pub fn observe_file_op(&mut self, path: &str, operation: &str) {
        *self.file_baseline.known_paths
            .entry(path.to_string())
            .or_insert(0) += 1;

        self.file_baseline.path_operations
            .entry(path.to_string())
            .or_default()
            .push(operation.to_string());

        self.updated_at = Utc::now();
    }

    /// Record a login observation
    pub fn observe_login(&mut self, source: &str, method: &str, timestamp: DateTime<Utc>) {
        *self.auth_baseline.known_sources
            .entry(source.to_string())
            .or_insert(0) += 1;

        *self.auth_baseline.known_methods
            .entry(method.to_string())
            .or_insert(0) += 1;

        let hour = timestamp.hour() as usize;
        self.auth_baseline.login_hours[hour] += 1;

        self.updated_at = Utc::now();
    }

    /// Check if a process executable is known in baseline
    pub fn is_known_process(&self, executable: &str) -> bool {
        self.process_baseline.known_executables.contains_key(executable)
    }

    /// Check if a parent-child process relationship is known
    pub fn is_known_parent_child(&self, parent: &str, child: &str) -> bool {
        self.process_baseline.known_parent_child
            .get(parent)
            .map(|children| children.contains(&child.to_string()))
            .unwrap_or(false)
    }

    /// Check if a network destination is known
    pub fn is_known_destination(&self, dst_ip: &str) -> bool {
        self.network_baseline.known_destinations.contains_key(dst_ip)
    }

    /// Check if a port is known
    pub fn is_known_port(&self, port: u16) -> bool {
        self.network_baseline.known_ports.contains_key(&port)
    }

    /// How mature is this baseline? (0.0 = no data, 1.0 = 30+ days)
    pub fn maturity(&self) -> f64 {
        (self.observation_days as f64 / 30.0).min(1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_baseline_model() {
        let mut model = BaselineModel::new(Uuid::new_v4(), BaselineEntityType::Asset);

        model.observe_process("/usr/bin/bash", None, "root", Utc::now());
        model.observe_process("/usr/bin/curl", Some("/usr/bin/bash"), "root", Utc::now());

        assert!(model.is_known_process("/usr/bin/bash"));
        assert!(model.is_known_process("/usr/bin/curl"));
        assert!(!model.is_known_process("/tmp/malware"));
        assert!(model.is_known_parent_child("/usr/bin/bash", "/usr/bin/curl"));
    }

    #[test]
    fn test_network_baseline() {
        let mut model = BaselineModel::new(Uuid::new_v4(), BaselineEntityType::Asset);

        model.observe_connection("93.184.216.34", 443, Some("example.com"));
        assert!(model.is_known_destination("93.184.216.34"));
        assert!(model.is_known_port(443));
        assert!(!model.is_known_destination("10.0.0.1"));
    }
}

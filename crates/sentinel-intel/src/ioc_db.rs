//! Local IOC (Indicator of Compromise) database.
//! Supports STIX 2.1, MISP JSON, and plain IOC list imports.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// Type of IOC indicator.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IocType {
    Ip,
    Cidr,
    Domain,
    Subdomain,
    Url,
    Sha256,
    Sha1,
    Md5,
    Filename,
    Mutex,
    RegistryKey,
    Email,
    CertFingerprint,
    Ja3,
    Ja3s,
}

/// An IOC record stored in the database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocRecord {
    pub id: Uuid,
    pub ioc_type: IocType,
    pub value: String,
    pub source: String,
    pub description: Option<String>,
    pub severity: IocSeverity,
    pub confidence: f64,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub tags: Vec<String>,
    pub imported_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IocSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// IOC match result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocMatch {
    pub ioc: IocRecord,
    pub matched_field: String,
    pub matched_value: String,
    pub match_time: DateTime<Utc>,
}

/// Local IOC database.
pub struct LocalIocDatabase {
    by_type: HashMap<IocType, HashMap<String, IocRecord>>,
    total_count: usize,
}

impl LocalIocDatabase {
    pub fn new() -> Self {
        Self {
            by_type: HashMap::new(),
            total_count: 0,
        }
    }

    /// Add a single IOC.
    pub fn add_ioc(&mut self, record: IocRecord) {
        let entry = self.by_type.entry(record.ioc_type.clone()).or_default();
        entry.insert(record.value.to_lowercase(), record);
        self.total_count += 1;
    }

    /// Import a plain list of IOCs (one per line).
    pub fn import_plain_list(&mut self, content: &str, ioc_type: IocType, source: &str) -> u64 {
        let mut count = 0u64;
        for line in content.lines() {
            let value = line.trim();
            if value.is_empty() || value.starts_with('#') {
                continue;
            }
            self.add_ioc(IocRecord {
                id: Uuid::new_v4(),
                ioc_type: ioc_type.clone(),
                value: value.to_string(),
                source: source.to_string(),
                description: None,
                severity: IocSeverity::Medium,
                confidence: 0.7,
                first_seen: None,
                last_seen: None,
                tags: Vec::new(),
                imported_at: Utc::now(),
            });
            count += 1;
        }
        count
    }

    /// Import STIX 2.1 bundle (simplified JSON parsing).
    pub fn import_stix_json(&mut self, json_str: &str, source: &str) -> crate::Result<u64> {
        let parsed: serde_json::Value = serde_json::from_str(json_str)
            .map_err(|e| crate::IntelError::Import(e.to_string()))?;

        let objects = parsed.get("objects").and_then(|o| o.as_array())
            .ok_or_else(|| crate::IntelError::Import("No objects array in STIX bundle".to_string()))?;

        let mut count = 0u64;
        for obj in objects {
            if obj.get("type").and_then(|t| t.as_str()) != Some("indicator") {
                continue;
            }
            if let Some(pattern) = obj.get("pattern").and_then(|p| p.as_str()) {
                if let Some((ioc_type, value)) = parse_stix_pattern(pattern) {
                    let description = obj.get("description").and_then(|d| d.as_str());
                    self.add_ioc(IocRecord {
                        id: Uuid::new_v4(),
                        ioc_type,
                        value,
                        source: source.to_string(),
                        description: description.map(|d| d.to_string()),
                        severity: IocSeverity::High,
                        confidence: 0.8,
                        first_seen: None,
                        last_seen: None,
                        tags: Vec::new(),
                        imported_at: Utc::now(),
                    });
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Match an IP address against the IOC database.
    pub fn match_ip(&self, ip: &str) -> Option<IocMatch> {
        let normalized = ip.to_lowercase();
        self.by_type.get(&IocType::Ip)
            .and_then(|m| m.get(&normalized))
            .map(|ioc| IocMatch {
                ioc: ioc.clone(),
                matched_field: "ip".to_string(),
                matched_value: ip.to_string(),
                match_time: Utc::now(),
            })
    }

    /// Match a domain against the IOC database.
    pub fn match_domain(&self, domain: &str) -> Option<IocMatch> {
        let normalized = domain.to_lowercase();
        self.by_type.get(&IocType::Domain)
            .and_then(|m| m.get(&normalized))
            .map(|ioc| IocMatch {
                ioc: ioc.clone(),
                matched_field: "domain".to_string(),
                matched_value: domain.to_string(),
                match_time: Utc::now(),
            })
    }

    /// Match a hash against the IOC database.
    pub fn match_hash(&self, hash: &str) -> Option<IocMatch> {
        let normalized = hash.to_lowercase();
        for hash_type in &[IocType::Sha256, IocType::Sha1, IocType::Md5] {
            if let Some(m) = self.by_type.get(hash_type) {
                if let Some(ioc) = m.get(&normalized) {
                    return Some(IocMatch {
                        ioc: ioc.clone(),
                        matched_field: format!("{:?}", hash_type).to_lowercase(),
                        matched_value: hash.to_string(),
                        match_time: Utc::now(),
                    });
                }
            }
        }
        None
    }

    /// Get total IOC count.
    pub fn count(&self) -> usize {
        self.total_count
    }

    /// Get IOC counts by type.
    pub fn counts_by_type(&self) -> HashMap<IocType, usize> {
        self.by_type.iter().map(|(k, v)| (k.clone(), v.len())).collect()
    }
}

impl Default for LocalIocDatabase {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_stix_pattern(pattern: &str) -> Option<(IocType, String)> {
    // Parse STIX patterns like: [ipv4-addr:value = '1.2.3.4']
    let inner = pattern.trim_start_matches('[').trim_end_matches(']');
    if inner.contains("ipv4-addr:value") || inner.contains("ipv6-addr:value") {
        extract_stix_value(inner).map(|v| (IocType::Ip, v))
    } else if inner.contains("domain-name:value") {
        extract_stix_value(inner).map(|v| (IocType::Domain, v))
    } else if inner.contains("file:hashes.'SHA-256'") {
        extract_stix_value(inner).map(|v| (IocType::Sha256, v))
    } else if inner.contains("file:hashes.'MD5'") {
        extract_stix_value(inner).map(|v| (IocType::Md5, v))
    } else if inner.contains("url:value") {
        extract_stix_value(inner).map(|v| (IocType::Url, v))
    } else {
        None
    }
}

fn extract_stix_value(pattern: &str) -> Option<String> {
    let start = pattern.find('\'')?;
    let end = pattern[start + 1..].find('\'')?;
    Some(pattern[start + 1..start + 1 + end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_import_plain_list() {
        let mut db = LocalIocDatabase::new();
        let list = "1.2.3.4\n5.6.7.8\n# comment\n\n9.10.11.12";
        let count = db.import_plain_list(list, IocType::Ip, "test");
        assert_eq!(count, 3);
        assert_eq!(db.count(), 3);
    }

    #[test]
    fn test_match_ip() {
        let mut db = LocalIocDatabase::new();
        db.import_plain_list("1.2.3.4\n5.6.7.8", IocType::Ip, "test");
        assert!(db.match_ip("1.2.3.4").is_some());
        assert!(db.match_ip("99.99.99.99").is_none());
    }

    #[test]
    fn test_match_domain() {
        let mut db = LocalIocDatabase::new();
        db.import_plain_list("evil.com\nmalware.org", IocType::Domain, "test");
        assert!(db.match_domain("evil.com").is_some());
        assert!(db.match_domain("EVIL.COM").is_some()); // case insensitive
        assert!(db.match_domain("good.com").is_none());
    }

    #[test]
    fn test_match_hash() {
        let mut db = LocalIocDatabase::new();
        db.import_plain_list("abc123def456", IocType::Sha256, "test");
        assert!(db.match_hash("abc123def456").is_some());
        assert!(db.match_hash("ABC123DEF456").is_some());
    }

    #[test]
    fn test_import_stix() {
        let mut db = LocalIocDatabase::new();
        let stix = r#"{
            "type": "bundle",
            "objects": [
                {"type": "indicator", "pattern": "[ipv4-addr:value = '10.20.30.40']", "description": "C2 server"},
                {"type": "indicator", "pattern": "[domain-name:value = 'bad.example.com']"},
                {"type": "identity", "name": "test"}
            ]
        }"#;
        let count = db.import_stix_json(stix, "test_stix").unwrap();
        assert_eq!(count, 2);
        assert!(db.match_ip("10.20.30.40").is_some());
        assert!(db.match_domain("bad.example.com").is_some());
    }
}

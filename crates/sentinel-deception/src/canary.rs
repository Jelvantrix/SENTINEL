//! Canary tokens and tripwire files — invisible markers that trigger alerts when accessed.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Types of canary tokens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CanaryType {
    /// File canary — triggers when a specific file is read/opened.
    File,
    /// Directory canary — triggers when a directory is listed/accessed.
    Directory,
    /// DNS canary — unique hostname that triggers on DNS resolution.
    Dns,
    /// URL canary — unique URL that triggers on HTTP request.
    Url,
    /// Credential canary — fake credentials in config files.
    Credential,
    /// Database canary — fake database records that trigger on query.
    Database,
    /// Registry canary — Windows registry key that triggers on read.
    Registry,
    /// AWS key canary — fake AWS credentials that trigger on use.
    AwsKey,
    /// Document canary — embedded tracking in documents.
    Document,
    /// Email canary — unique email address that triggers on send.
    Email,
}

/// A deployed canary token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryToken {
    /// Unique token ID.
    pub token_id: Uuid,
    /// Type of canary.
    pub canary_type: CanaryType,
    /// Location where the canary is deployed.
    pub location: String,
    /// Unique trigger value (DNS name, URL path, credential, etc.).
    pub trigger_value: String,
    /// Description for the analyst.
    pub description: String,
    /// When the canary was deployed.
    pub deployed_at: DateTime<Utc>,
    /// Whether the canary has been triggered.
    pub triggered: bool,
    /// Trigger events.
    pub triggers: Vec<CanaryTrigger>,
    /// Alert severity when triggered (1-10).
    pub alert_severity: u8,
}

/// A canary trigger event — when an attacker touches a canary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryTrigger {
    /// When the trigger occurred.
    pub timestamp: DateTime<Utc>,
    /// Source IP.
    pub source_ip: Option<String>,
    /// Source hostname.
    pub source_hostname: Option<String>,
    /// User/process that accessed the canary.
    pub accessor: String,
    /// How the canary was accessed.
    pub access_method: String,
    /// Additional context.
    pub context: std::collections::HashMap<String, String>,
}

/// Canary token generator.
pub struct CanaryFactory {
    /// Namespace for generating unique tokens.
    namespace: String,
}

impl CanaryFactory {
    /// Create a new canary factory.
    pub fn new(namespace: &str) -> Self {
        Self { namespace: namespace.to_string() }
    }

    /// Generate a unique canary DNS hostname.
    pub fn generate_dns_canary(&self, description: &str) -> CanaryToken {
        let token_id = Uuid::now_v7();
        let mut hasher = Sha256::new();
        hasher.update(format!("{token_id}-{}", self.namespace).as_bytes());
        let hash = format!("{:x}", hasher.finalize());
        let subdomain = &hash[..12];

        CanaryToken {
            token_id,
            canary_type: CanaryType::Dns,
            location: format!("{subdomain}.canary.{}.internal", self.namespace),
            trigger_value: subdomain.to_string(),
            description: description.to_string(),
            deployed_at: Utc::now(),
            triggered: false,
            triggers: Vec::new(),
            alert_severity: 9,
        }
    }

    /// Generate a canary credential (fake username/password for config files).
    pub fn generate_credential_canary(&self, service: &str) -> CanaryToken {
        let token_id = Uuid::now_v7();
        let mut hasher = Sha256::new();
        hasher.update(format!("{token_id}-cred-{service}").as_bytes());
        let hash = format!("{:x}", hasher.finalize());

        let fake_user = format!("svc_{service}_prod");
        let fake_pass = format!("{}!Pr0d2024", &hash[..16]);

        CanaryToken {
            token_id,
            canary_type: CanaryType::Credential,
            location: format!("/etc/{service}/config.yml"),
            trigger_value: format!("{fake_user}:{fake_pass}"),
            description: format!("Canary credentials for {service}"),
            deployed_at: Utc::now(),
            triggered: false,
            triggers: Vec::new(),
            alert_severity: 10,
        }
    }

    /// Generate a canary file that triggers on access.
    pub fn generate_file_canary(&self, path: &str, description: &str) -> CanaryToken {
        CanaryToken {
            token_id: Uuid::now_v7(),
            canary_type: CanaryType::File,
            location: path.to_string(),
            trigger_value: path.to_string(),
            description: description.to_string(),
            deployed_at: Utc::now(),
            triggered: false,
            triggers: Vec::new(),
            alert_severity: 8,
        }
    }

    /// Generate a fake AWS key canary.
    pub fn generate_aws_key_canary(&self) -> CanaryToken {
        let token_id = Uuid::now_v7();
        let mut hasher = Sha256::new();
        hasher.update(format!("{token_id}-aws").as_bytes());
        let hash = format!("{:x}", hasher.finalize());

        let fake_key_id = format!("AKIA{}", &hash[..16].to_uppercase());
        let fake_secret = &hash[..40];

        CanaryToken {
            token_id,
            canary_type: CanaryType::AwsKey,
            location: "/root/.aws/credentials".to_string(),
            trigger_value: format!("{fake_key_id}:{fake_secret}"),
            description: "Canary AWS credentials — triggers on any AWS API call".to_string(),
            deployed_at: Utc::now(),
            triggered: false,
            triggers: Vec::new(),
            alert_severity: 10,
        }
    }

    /// Generate a URL canary token.
    pub fn generate_url_canary(&self, description: &str) -> CanaryToken {
        let token_id = Uuid::now_v7();
        let path = format!("/api/v1/internal/{}", token_id.as_hyphenated());

        CanaryToken {
            token_id,
            canary_type: CanaryType::Url,
            location: path.clone(),
            trigger_value: path,
            description: description.to_string(),
            deployed_at: Utc::now(),
            triggered: false,
            triggers: Vec::new(),
            alert_severity: 8,
        }
    }
}

/// Pre-built canary deployment strategies.
pub fn recommended_canary_placements() -> Vec<(&'static str, CanaryType, &'static str, u8)> {
    vec![
        ("/etc/shadow.bak", CanaryType::File, "Fake shadow backup — high-value target for credential theft", 10),
        ("/home/admin/.ssh/authorized_keys2", CanaryType::File, "Fake SSH authorized keys — triggers on lateral movement", 9),
        ("/opt/backup/db-credentials.json", CanaryType::File, "Fake database credentials — triggers on data theft", 10),
        ("/var/www/.env.production", CanaryType::File, "Fake production environment file — triggers on web app recon", 8),
        ("admin-portal.internal", CanaryType::Dns, "Fake admin portal DNS — triggers on internal recon", 7),
        ("vpn-gateway.corp.internal", CanaryType::Dns, "Fake VPN gateway DNS — triggers on network recon", 7),
        ("/api/admin/debug", CanaryType::Url, "Fake admin debug endpoint — triggers on web app scanning", 8),
        ("backup-svc:Backup2024!", CanaryType::Credential, "Fake backup service credential — triggers on cred stuffing", 10),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_canary() {
        let factory = CanaryFactory::new("sentinel");
        let canary = factory.generate_dns_canary("Test DNS canary");
        assert_eq!(canary.canary_type, CanaryType::Dns);
        assert!(canary.location.contains("canary.sentinel.internal"));
        assert_eq!(canary.alert_severity, 9);
    }

    #[test]
    fn test_credential_canary() {
        let factory = CanaryFactory::new("sentinel");
        let canary = factory.generate_credential_canary("mysql");
        assert!(canary.trigger_value.contains("svc_mysql_prod"));
        assert_eq!(canary.alert_severity, 10);
    }

    #[test]
    fn test_aws_key_canary() {
        let factory = CanaryFactory::new("sentinel");
        let canary = factory.generate_aws_key_canary();
        assert!(canary.trigger_value.starts_with("AKIA"));
        assert_eq!(canary.canary_type, CanaryType::AwsKey);
    }

    #[test]
    fn test_file_canary() {
        let factory = CanaryFactory::new("sentinel");
        let canary = factory.generate_file_canary("/etc/shadow.bak", "Shadow backup canary");
        assert_eq!(canary.canary_type, CanaryType::File);
        assert_eq!(canary.location, "/etc/shadow.bak");
    }

    #[test]
    fn test_url_canary() {
        let factory = CanaryFactory::new("sentinel");
        let canary = factory.generate_url_canary("Admin endpoint canary");
        assert!(canary.location.starts_with("/api/v1/internal/"));
    }

    #[test]
    fn test_recommended_placements() {
        let placements = recommended_canary_placements();
        assert!(placements.len() >= 8);
        assert!(placements.iter().any(|(_, t, _, _)| *t == CanaryType::File));
        assert!(placements.iter().any(|(_, t, _, _)| *t == CanaryType::Dns));
    }
}

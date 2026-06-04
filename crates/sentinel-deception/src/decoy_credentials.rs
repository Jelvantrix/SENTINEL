//! Decoy credential generation — creates realistic-looking fake credentials
//! that trigger alerts when used anywhere.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A decoy credential set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyCredential {
    /// Unique ID.
    pub id: Uuid,
    /// Service the credential is for.
    pub service: String,
    /// Username.
    pub username: String,
    /// Password (or token).
    pub password: String,
    /// Where the credential is planted.
    pub planted_location: String,
    /// Type of credential.
    pub credential_type: DecoyCredentialType,
}

/// Types of decoy credentials.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DecoyCredentialType {
    /// Database connection string.
    DatabaseConnection,
    /// API key.
    ApiKey,
    /// SSH key (private).
    SshKey,
    /// AWS access key.
    AwsKey,
    /// Service account.
    ServiceAccount,
    /// OAuth token.
    OAuthToken,
    /// VPN credential.
    VpnCredential,
    /// LDAP/AD credential.
    LdapCredential,
}

/// Generate a realistic-looking decoy credential set for common services.
pub fn generate_decoy_set(organization: &str) -> Vec<DecoyCredential> {
    let org_lower = organization.to_lowercase().replace(' ', "-");
    vec![
        DecoyCredential {
            id: Uuid::now_v7(),
            service: "MySQL Production".to_string(),
            username: format!("svc_{org_lower}_db"),
            password: generate_realistic_password("mysql"),
            planted_location: "/opt/app/config/database.yml".to_string(),
            credential_type: DecoyCredentialType::DatabaseConnection,
        },
        DecoyCredential {
            id: Uuid::now_v7(),
            service: "AWS Production".to_string(),
            username: format!("AKIA{}", hash_short(&format!("{org_lower}-aws"), 16).to_uppercase()),
            password: hash_short(&format!("{org_lower}-aws-secret"), 40),
            planted_location: "/home/deploy/.aws/credentials".to_string(),
            credential_type: DecoyCredentialType::AwsKey,
        },
        DecoyCredential {
            id: Uuid::now_v7(),
            service: "Internal API".to_string(),
            username: format!("api-{org_lower}-internal"),
            password: format!("sk-{}", hash_short(&format!("{org_lower}-api"), 48)),
            planted_location: "/etc/app/.env.production".to_string(),
            credential_type: DecoyCredentialType::ApiKey,
        },
        DecoyCredential {
            id: Uuid::now_v7(),
            service: "VPN Gateway".to_string(),
            username: format!("vpn_{org_lower}_admin"),
            password: generate_realistic_password("vpn"),
            planted_location: "/etc/openvpn/auth.txt".to_string(),
            credential_type: DecoyCredentialType::VpnCredential,
        },
        DecoyCredential {
            id: Uuid::now_v7(),
            service: "LDAP/Active Directory".to_string(),
            username: format!("svc-backup@{org_lower}.local"),
            password: generate_realistic_password("ldap"),
            planted_location: "/opt/backup/ldap-config.json".to_string(),
            credential_type: DecoyCredentialType::LdapCredential,
        },
        DecoyCredential {
            id: Uuid::now_v7(),
            service: "Service Account".to_string(),
            username: format!("sa-monitoring-{org_lower}"),
            password: generate_realistic_password("svc"),
            planted_location: "/etc/monitoring/credentials.json".to_string(),
            credential_type: DecoyCredentialType::ServiceAccount,
        },
    ]
}

fn hash_short(input: &str, len: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let hash = format!("{:x}", hasher.finalize());
    hash[..len.min(hash.len())].to_string()
}

fn generate_realistic_password(service: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{service}-{}", Uuid::now_v7()).as_bytes());
    let hash = format!("{:x}", hasher.finalize());
    format!("{}!Pr0d_{}", service.chars().next().unwrap_or('X').to_uppercase(), &hash[..12])
}

/// Generate a fake .env file content with canary credentials.
pub fn generate_fake_env_file(org: &str) -> String {
    let creds = generate_decoy_set(org);
    let mut env = String::new();
    env.push_str("# Production Environment Configuration\n");
    env.push_str("# WARNING: Do not commit this file\n\n");
    for cred in &creds {
        let key = cred.service.to_uppercase().replace(' ', "_");
        env.push_str(&format!("{key}_USER={}\n", cred.username));
        env.push_str(&format!("{key}_PASS={}\n", cred.password));
        env.push('\n');
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_decoy_set() {
        let creds = generate_decoy_set("Acme Corp");
        assert!(creds.len() >= 5);
        assert!(creds.iter().any(|c| c.credential_type == DecoyCredentialType::AwsKey));
        assert!(creds.iter().any(|c| c.credential_type == DecoyCredentialType::DatabaseConnection));
    }

    #[test]
    fn test_fake_env_file() {
        let env = generate_fake_env_file("TestOrg");
        assert!(env.contains("_USER="));
        assert!(env.contains("_PASS="));
        assert!(env.contains("Production"));
    }

    #[test]
    fn test_credentials_look_realistic() {
        let creds = generate_decoy_set("Corp");
        for cred in &creds {
            assert!(!cred.username.is_empty());
            assert!(cred.password.len() >= 10);
        }
    }
}

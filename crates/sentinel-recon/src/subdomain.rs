//! Subdomain enumeration — dictionary-based, permutation, and certificate transparency.

use serde::{Deserialize, Serialize};

/// Discovered subdomain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subdomain {
    /// Full subdomain name.
    pub name: String,
    /// Discovery source.
    pub source: DiscoverySource,
    /// Resolved IPs.
    pub ips: Vec<String>,
    /// HTTP status if web-accessible.
    pub http_status: Option<u16>,
    /// Is this a wildcard domain.
    pub is_wildcard: bool,
}

/// How the subdomain was discovered.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DiscoverySource {
    /// Dictionary brute force.
    Dictionary,
    /// Certificate Transparency logs.
    CertTransparency,
    /// DNS zone transfer.
    ZoneTransfer,
    /// Permutation/mutation.
    Permutation,
    /// Search engine.
    SearchEngine,
    /// Reverse DNS.
    ReverseDns,
}

/// Common subdomain wordlist for enumeration.
pub fn common_subdomains() -> Vec<&'static str> {
    vec![
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
        "admin", "api", "dev", "staging", "test", "beta", "demo", "docs", "blog",
        "shop", "store", "app", "cdn", "static", "assets", "media", "img", "images",
        "vpn", "remote", "gateway", "proxy", "git", "gitlab", "github", "jenkins",
        "ci", "cd", "docker", "k8s", "kubernetes", "grafana", "prometheus", "kibana",
        "elastic", "redis", "mongo", "mysql", "postgres", "db", "database", "backup",
        "old", "legacy", "internal", "intranet", "portal", "dashboard", "panel",
        "login", "auth", "sso", "oauth", "m", "mobile", "api-v2", "v2", "v1",
        "sandbox", "stage", "uat", "qa", "prod", "production", "cms", "wp",
        "cpanel", "whm", "autodiscover", "exchange", "owa", "mx", "imap",
    ]
}

/// Generate subdomain permutations from a base domain.
pub fn generate_permutations(domain: &str, base_words: &[&str]) -> Vec<String> {
    let mut perms = Vec::new();
    let domain_parts: Vec<&str> = domain.split('.').collect();
    if domain_parts.is_empty() { return perms; }

    let base = domain_parts[0];
    let rest: String = domain_parts[1..].join(".");

    for word in base_words {
        perms.push(format!("{word}.{domain}"));
        perms.push(format!("{word}-{base}.{rest}"));
        perms.push(format!("{base}-{word}.{rest}"));
    }
    perms
}

/// Check for wildcard DNS.
pub fn is_likely_wildcard(responses: &[(&str, bool)]) -> bool {
    if responses.len() < 3 { return false; }
    let resolved = responses.iter().filter(|(_, r)| *r).count();
    let ratio = resolved as f64 / responses.len() as f64;
    ratio > 0.9 // If >90% of random subdomains resolve, likely wildcard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_common_subdomains() {
        let subs = common_subdomains();
        assert!(subs.len() >= 70);
        assert!(subs.contains(&"admin"));
        assert!(subs.contains(&"api"));
    }

    #[test]
    fn test_permutations() {
        let perms = generate_permutations("example.com", &["dev", "staging"]);
        assert!(perms.iter().any(|p| p.contains("dev")));
        assert!(perms.len() >= 4);
    }

    #[test]
    fn test_wildcard_detection() {
        let responses: Vec<(&str, bool)> = vec![("random1", true), ("random2", true), ("random3", true), ("random4", true)];
        assert!(is_likely_wildcard(&responses));
        let non_wild: Vec<(&str, bool)> = vec![("random1", false), ("random2", false), ("random3", true)];
        assert!(!is_likely_wildcard(&non_wild));
    }
}

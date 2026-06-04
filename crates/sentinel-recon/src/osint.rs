//! OSINT aggregation — Google dork generation, metadata extraction, email harvesting patterns.

use serde::{Deserialize, Serialize};

/// OSINT finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsintFinding {
    /// Source of the finding.
    pub source: OsintSource,
    /// Finding type.
    pub finding_type: String,
    /// Value.
    pub value: String,
    /// Confidence.
    pub confidence: f64,
}

/// OSINT sources.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OsintSource {
    /// Google dorking.
    GoogleDork,
    /// Certificate transparency.
    CertTransparency,
    /// WHOIS data.
    Whois,
    /// GitHub/code repos.
    CodeRepo,
    /// Paste sites.
    PasteSite,
    /// Social media.
    SocialMedia,
}

/// Generate Google dorks for a target domain.
pub fn generate_google_dorks(domain: &str) -> Vec<(String, &'static str)> {
    vec![
        (format!("site:{domain} filetype:pdf"), "PDF documents"),
        (format!("site:{domain} filetype:doc OR filetype:docx"), "Word documents"),
        (format!("site:{domain} filetype:xls OR filetype:xlsx"), "Excel spreadsheets"),
        (format!("site:{domain} filetype:sql"), "SQL database dumps"),
        (format!("site:{domain} filetype:log"), "Log files"),
        (format!("site:{domain} filetype:env"), "Environment files"),
        (format!("site:{domain} filetype:bak"), "Backup files"),
        (format!("site:{domain} filetype:conf OR filetype:cfg"), "Configuration files"),
        (format!("site:{domain} intitle:\"index of\""), "Directory listings"),
        (format!("site:{domain} inurl:admin"), "Admin panels"),
        (format!("site:{domain} inurl:login"), "Login pages"),
        (format!("site:{domain} inurl:api"), "API endpoints"),
        (format!("site:{domain} \"password\" OR \"passwd\" filetype:txt"), "Exposed passwords"),
        (format!("site:{domain} ext:xml | ext:json | ext:yaml"), "Config/data files"),
        (format!("\"{domain}\" site:github.com"), "GitHub references"),
        (format!("\"{domain}\" site:pastebin.com"), "Pastebin leaks"),
        (format!("site:{domain} inurl:wp-admin"), "WordPress admin"),
        (format!("site:{domain} inurl:phpinfo"), "PHP info pages"),
        (format!("site:{domain} \"error\" OR \"warning\" OR \"exception\""), "Error messages"),
        (format!("site:{domain} inurl:backup"), "Backup directories"),
    ]
}

/// Common email patterns for an organization.
pub fn email_patterns(domain: &str) -> Vec<String> {
    vec![
        format!("admin@{domain}"), format!("info@{domain}"),
        format!("support@{domain}"), format!("help@{domain}"),
        format!("contact@{domain}"), format!("sales@{domain}"),
        format!("security@{domain}"), format!("abuse@{domain}"),
        format!("postmaster@{domain}"), format!("webmaster@{domain}"),
        format!("noc@{domain}"), format!("hr@{domain}"),
    ]
}

/// Generate GitHub search queries for leaked secrets.
pub fn github_dorks(org: &str) -> Vec<(String, &'static str)> {
    vec![
        (format!("\"{org}\" password"), "Leaked passwords"),
        (format!("\"{org}\" api_key OR apikey"), "API keys"),
        (format!("\"{org}\" secret_key OR secret"), "Secret keys"),
        (format!("\"{org}\" AWS_ACCESS_KEY"), "AWS credentials"),
        (format!("\"{org}\" PRIVATE KEY"), "Private keys"),
        (format!("\"{org}\" jdbc: OR mysql://"), "Database connection strings"),
        (format!("\"{org}\" token"), "Access tokens"),
        (format!("\"{org}\" .env"), "Environment files"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_google_dorks() {
        let dorks = generate_google_dorks("example.com");
        assert!(dorks.len() >= 15);
        assert!(dorks.iter().any(|(d, _)| d.contains("filetype:pdf")));
    }

    #[test]
    fn test_email_patterns() {
        let emails = email_patterns("example.com");
        assert!(emails.contains(&"admin@example.com".to_string()));
    }

    #[test]
    fn test_github_dorks() {
        let dorks = github_dorks("acme-corp");
        assert!(dorks.iter().any(|(d, _)| d.contains("AWS_ACCESS_KEY")));
    }
}

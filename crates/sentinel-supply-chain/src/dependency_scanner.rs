//! Dependency vulnerability scanning — check dependencies against known vulnerabilities.

use serde::{Deserialize, Serialize};

/// Vulnerability finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityFinding {
    /// Package name.
    pub package: String,
    /// Installed version.
    pub version: String,
    /// CVE ID.
    pub cve_id: String,
    /// Severity.
    pub severity: VulnSeverity,
    /// CVSS score.
    pub cvss_score: f64,
    /// Fixed in version.
    pub fixed_in: Option<String>,
    /// Description.
    pub description: String,
}

/// Vulnerability severity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum VulnSeverity { Critical, High, Medium, Low, Info }

/// Local vulnerability database entry.
#[derive(Debug, Clone)]
pub struct VulnDbEntry {
    /// Package name.
    pub package: String,
    /// Affected version ranges.
    pub affected_versions: Vec<String>,
    /// CVE ID.
    pub cve_id: String,
    /// Severity.
    pub severity: VulnSeverity,
    /// CVSS score.
    pub cvss: f64,
    /// Fixed version.
    pub fixed: Option<String>,
    /// Description.
    pub description: String,
}

/// Check a package version against the vulnerability database.
pub fn check_vulnerabilities(package: &str, version: &str, db: &[VulnDbEntry]) -> Vec<VulnerabilityFinding> {
    db.iter()
        .filter(|entry| entry.package == package)
        .filter(|entry| entry.affected_versions.iter().any(|v| version_matches(version, v)))
        .map(|entry| VulnerabilityFinding {
            package: package.to_string(), version: version.to_string(),
            cve_id: entry.cve_id.clone(), severity: entry.severity.clone(),
            cvss_score: entry.cvss, fixed_in: entry.fixed.clone(),
            description: entry.description.clone(),
        })
        .collect()
}

fn version_matches(version: &str, pattern: &str) -> bool {
    if pattern == "*" { return true; }
    if pattern.starts_with('<') {
        let target = pattern.trim_start_matches('<').trim();
        return version < target;
    }
    version.starts_with(pattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_vuln() {
        let db = vec![VulnDbEntry {
            package: "openssl".into(), affected_versions: vec!["< 3.0.8".into()],
            cve_id: "CVE-2023-0286".into(), severity: VulnSeverity::High,
            cvss: 7.4, fixed: Some("3.0.8".into()),
            description: "X.400 address type confusion".into(),
        }];
        let findings = check_vulnerabilities("openssl", "3.0.7", &db);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cve_id, "CVE-2023-0286");
    }
}

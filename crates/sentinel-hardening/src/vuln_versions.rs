//! Vulnerable service version tracking with local CVE database.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveRecord {
    pub cve_id: String, pub description: String, pub cvss_score: f64,
    pub affected_product: String, pub affected_versions: Vec<String>,
    pub patched_version: Option<String>,
}

pub struct VulnVersionTracker { cves: Vec<CveRecord> }

impl VulnVersionTracker {
    pub fn new() -> Self { Self { cves: Vec::new() } }
    pub fn import_cve_list(&mut self, content: &str) -> u64 {
        let mut count = 0u64;
        for line in content.lines() {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() >= 4 {
                self.cves.push(CveRecord {
                    cve_id: parts[0].to_string(), description: parts[1].to_string(),
                    cvss_score: parts[2].parse().unwrap_or(0.0),
                    affected_product: parts[3].to_string(),
                    affected_versions: Vec::new(), patched_version: None,
                });
                count += 1;
            }
        }
        count
    }
    pub fn match_version(&self, product: &str, _version: &str) -> Vec<&CveRecord> {
        self.cves.iter().filter(|c| c.affected_product.contains(product)).collect()
    }
    pub fn cve_count(&self) -> usize { self.cves.len() }
}

impl Default for VulnVersionTracker { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_vuln_tracker() {
        let mut tracker = VulnVersionTracker::new();
        tracker.import_cve_list("CVE-2024-1234|Test vuln|9.8|openssh");
        assert_eq!(tracker.cve_count(), 1);
        assert!(!tracker.match_version("openssh", "8.0").is_empty());
    }
}

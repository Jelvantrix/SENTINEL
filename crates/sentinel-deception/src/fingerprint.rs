//! Network and system fingerprinting — identifies attackers across sessions.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Complete fingerprint of a network connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionFingerprint {
    /// JA3 fingerprint (TLS client hello hash).
    pub ja3: Option<String>,
    /// TCP fingerprint.
    pub tcp_fingerprint: TcpFingerprint,
    /// HTTP fingerprint.
    pub http_fingerprint: Option<HttpFingerprint>,
    /// SSH fingerprint.
    pub ssh_fingerprint: Option<SshFingerprint>,
    /// Combined unique ID for this fingerprint.
    pub fingerprint_id: String,
}

/// TCP-level fingerprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpFingerprint {
    /// Initial window size.
    pub window_size: u32,
    /// TTL value.
    pub ttl: u8,
    /// TCP options order.
    pub options: Vec<String>,
    /// Don't Fragment flag.
    pub dont_fragment: bool,
    /// Estimated OS from TCP stack.
    pub os_guess: Option<String>,
}

/// HTTP-level fingerprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpFingerprint {
    /// User-Agent string.
    pub user_agent: String,
    /// Accept header.
    pub accept: Option<String>,
    /// Accept-Language header.
    pub accept_language: Option<String>,
    /// Header order (order of HTTP headers is a fingerprint).
    pub header_order: Vec<String>,
    /// Is a known scanner/bot.
    pub is_scanner: bool,
}

/// SSH-level fingerprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshFingerprint {
    /// SSH client version string.
    pub client_version: String,
    /// Key exchange algorithms offered.
    pub kex_algorithms: Vec<String>,
    /// Host key algorithms offered.
    pub host_key_algorithms: Vec<String>,
    /// Encryption algorithms offered.
    pub ciphers: Vec<String>,
}

/// Generate a combined fingerprint hash from all available signals.
pub fn generate_fingerprint_id(
    ja3: Option<&str>,
    user_agent: Option<&str>,
    ssh_version: Option<&str>,
    ttl: u8,
    window_size: u32,
) -> String {
    let mut hasher = Sha256::new();
    if let Some(ja3) = ja3 { hasher.update(ja3.as_bytes()); }
    if let Some(ua) = user_agent { hasher.update(ua.as_bytes()); }
    if let Some(ssh) = ssh_version { hasher.update(ssh.as_bytes()); }
    hasher.update(ttl.to_le_bytes());
    hasher.update(window_size.to_le_bytes());
    format!("{:x}", hasher.finalize())[..16].to_string()
}

/// Detect OS from TTL value.
pub fn os_from_ttl(ttl: u8) -> &'static str {
    match ttl {
        1..=32 => "Unknown (very low TTL)",
        33..=64 => "Linux/Unix",
        65..=128 => "Windows",
        129..=255 => "Cisco/Network Device",
        0 => "Invalid",
    }
}

/// Detect known scanner user agents.
pub fn detect_scanner_ua(user_agent: &str) -> Option<&'static str> {
    let lower = user_agent.to_lowercase();
    let scanners: Vec<(&str, &str)> = vec![
        ("nmap", "Nmap NSE"),
        ("nikto", "Nikto"),
        ("sqlmap", "SQLMap"),
        ("dirbuster", "DirBuster"),
        ("gobuster", "GoBuster"),
        ("wpscan", "WPScan"),
        ("masscan", "Masscan"),
        ("zgrab", "ZGrab"),
        ("censys", "Censys Scanner"),
        ("shodan", "Shodan"),
        ("python-requests", "Python Requests (possible automation)"),
        ("curl/", "cURL (possible automation)"),
        ("wget/", "Wget (possible automation)"),
    ];

    for (pattern, name) in scanners {
        if lower.contains(pattern) { return Some(name); }
    }
    None
}

/// Fingerprint database for correlating attackers across sessions.
pub struct FingerprintDatabase {
    /// Map of fingerprint_id → list of IPs seen with this fingerprint.
    known_fingerprints: HashMap<String, Vec<String>>,
}

impl FingerprintDatabase {
    /// Create a new fingerprint database.
    pub fn new() -> Self {
        Self { known_fingerprints: HashMap::new() }
    }

    /// Register a fingerprint with an IP.
    pub fn register(&mut self, fingerprint_id: &str, ip: &str) {
        self.known_fingerprints
            .entry(fingerprint_id.to_string())
            .or_default()
            .push(ip.to_string());
    }

    /// Find other IPs with the same fingerprint (same attacker, different IP).
    pub fn find_related_ips(&self, fingerprint_id: &str) -> Vec<&String> {
        self.known_fingerprints.get(fingerprint_id)
            .map(|ips| ips.iter().collect())
            .unwrap_or_default()
    }

    /// Count of unique fingerprints.
    pub fn fingerprint_count(&self) -> usize {
        self.known_fingerprints.len()
    }
}

impl Default for FingerprintDatabase {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fingerprint_generation() {
        let id = generate_fingerprint_id(Some("abc123"), Some("Mozilla/5.0"), None, 64, 65535);
        assert_eq!(id.len(), 16);
    }

    #[test]
    fn test_os_from_ttl() {
        assert_eq!(os_from_ttl(64), "Linux/Unix");
        assert_eq!(os_from_ttl(128), "Windows");
        assert_eq!(os_from_ttl(255), "Cisco/Network Device");
    }

    #[test]
    fn test_scanner_detection() {
        assert_eq!(detect_scanner_ua("Nmap Scripting Engine"), Some("Nmap NSE"));
        assert_eq!(detect_scanner_ua("Mozilla/5.0 (Windows NT 10.0)"), None);
        assert_eq!(detect_scanner_ua("python-requests/2.28"), Some("Python Requests (possible automation)"));
    }

    #[test]
    fn test_fingerprint_database() {
        let mut db = FingerprintDatabase::new();
        db.register("fp-001", "1.2.3.4");
        db.register("fp-001", "5.6.7.8");
        db.register("fp-002", "9.10.11.12");

        let related = db.find_related_ips("fp-001");
        assert_eq!(related.len(), 2);
        assert_eq!(db.fingerprint_count(), 2);
    }
}

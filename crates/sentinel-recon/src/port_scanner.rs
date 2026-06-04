//! Port scanning and service fingerprinting.

use serde::{Deserialize, Serialize};

/// Port scan result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    /// Port number.
    pub port: u16,
    /// Port state.
    pub state: PortState,
    /// Service name.
    pub service: String,
    /// Version info.
    pub version: Option<String>,
    /// Banner.
    pub banner: Option<String>,
}

/// Port states.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PortState { Open, Closed, Filtered }

/// Well-known port to service mapping.
pub fn service_for_port(port: u16) -> &'static str {
    match port {
        21 => "FTP", 22 => "SSH", 23 => "Telnet", 25 => "SMTP",
        53 => "DNS", 80 => "HTTP", 110 => "POP3", 111 => "RPCBind",
        135 => "MSRPC", 139 => "NetBIOS", 143 => "IMAP", 443 => "HTTPS",
        445 => "SMB", 993 => "IMAPS", 995 => "POP3S", 1433 => "MSSQL",
        1521 => "Oracle", 2049 => "NFS", 3306 => "MySQL", 3389 => "RDP",
        5432 => "PostgreSQL", 5900 => "VNC", 5985 => "WinRM", 6379 => "Redis",
        8080 => "HTTP-Proxy", 8443 => "HTTPS-Alt", 9200 => "Elasticsearch",
        9090 => "Prometheus", 27017 => "MongoDB", 11211 => "Memcached",
        _ => "Unknown",
    }
}

/// Top ports for scanning.
pub fn top_ports() -> Vec<u16> {
    vec![
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985,
        6379, 8080, 8443, 9090, 9200, 27017, 11211,
    ]
}

/// Interesting/dangerous ports that should trigger alerts.
pub fn dangerous_ports() -> Vec<(u16, &'static str)> {
    vec![
        (23, "Telnet — unencrypted remote access"),
        (69, "TFTP — trivial file transfer, no auth"),
        (111, "RPCBind — information disclosure"),
        (135, "MSRPC — RPC endpoint mapper"),
        (139, "NetBIOS — legacy Windows sharing"),
        (445, "SMB — common attack vector (EternalBlue)"),
        (1099, "Java RMI — remote code execution risk"),
        (2049, "NFS — network file system, often misconfigured"),
        (3389, "RDP — remote desktop, brute-force target"),
        (5900, "VNC — often unencrypted"),
        (6379, "Redis — usually no authentication"),
        (9200, "Elasticsearch — often exposed without auth"),
        (11211, "Memcached — DDoS amplification"),
        (27017, "MongoDB — default no auth"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_service_mapping() {
        assert_eq!(service_for_port(22), "SSH");
        assert_eq!(service_for_port(443), "HTTPS");
        assert_eq!(service_for_port(3306), "MySQL");
    }

    #[test]
    fn test_top_ports() {
        assert!(top_ports().len() >= 25);
    }

    #[test]
    fn test_dangerous_ports() {
        let dangerous = dangerous_ports();
        assert!(dangerous.iter().any(|(p, _)| *p == 445));
        assert!(dangerous.iter().any(|(p, _)| *p == 6379));
    }
}

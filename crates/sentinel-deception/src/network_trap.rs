//! Network trap — monitors for unauthorized network activity and captures attacker traffic.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// A network trap configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkTrap {
    /// Trap ID.
    pub trap_id: String,
    /// Monitored port range.
    pub port_range: (u16, u16),
    /// Whitelisted IPs (legitimate traffic).
    pub whitelist: Vec<String>,
    /// Alert on any connection to these ports.
    pub alert_ports: Vec<u16>,
    /// Dark space IPs (unused addresses that should never receive traffic).
    pub dark_space: Vec<String>,
}

/// Captured network event from a trap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkTrapEvent {
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Source IP.
    pub source_ip: String,
    /// Source port.
    pub source_port: u16,
    /// Destination IP.
    pub dest_ip: String,
    /// Destination port.
    pub dest_port: u16,
    /// Protocol.
    pub protocol: TrapProtocol,
    /// Payload captured (first N bytes).
    pub payload_preview: Option<String>,
    /// Total bytes.
    pub total_bytes: u64,
    /// Classification.
    pub classification: TrapClassification,
}

/// Protocol captured.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TrapProtocol { Tcp, Udp, Icmp, Other }

/// Classification of trapped traffic.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TrapClassification {
    /// Port scan (multiple ports from same source).
    PortScan,
    /// Service probe (connection to known service port).
    ServiceProbe,
    /// Dark space activity (traffic to unused IP).
    DarkSpace,
    /// Lateral movement attempt.
    LateralMovement,
    /// Data exfiltration (outbound to unusual destination).
    Exfiltration,
    /// DNS tunneling.
    DnsTunneling,
    /// Unknown.
    Unknown,
}

/// Port scan detector within network traps.
pub struct PortScanDetector {
    /// Track connections per source IP: ip → set of destination ports.
    connections: HashMap<String, Vec<(u16, DateTime<Utc>)>>,
    /// Threshold for port scan detection.
    threshold: usize,
    /// Time window (seconds).
    window_secs: i64,
}

impl PortScanDetector {
    /// Create a new detector.
    pub fn new(threshold: usize, window_secs: i64) -> Self {
        Self { connections: HashMap::new(), threshold, window_secs }
    }

    /// Record a connection and check for port scanning.
    pub fn record_connection(&mut self, source_ip: &str, dest_port: u16) -> bool {
        let now = Utc::now();
        let entries = self.connections.entry(source_ip.to_string()).or_default();
        entries.push((dest_port, now));

        // Clean old entries
        let cutoff = now - chrono::Duration::seconds(self.window_secs);
        entries.retain(|(_, ts)| *ts >= cutoff);

        // Count unique ports
        let mut unique_ports: Vec<u16> = entries.iter().map(|(p, _)| *p).collect();
        unique_ports.sort_unstable();
        unique_ports.dedup();

        unique_ports.len() >= self.threshold
    }

    /// Get the number of unique ports scanned by an IP.
    pub fn ports_scanned(&self, source_ip: &str) -> usize {
        self.connections.get(source_ip)
            .map(|entries| {
                let mut ports: Vec<u16> = entries.iter().map(|(p, _)| *p).collect();
                ports.sort_unstable();
                ports.dedup();
                ports.len()
            })
            .unwrap_or(0)
    }
}

/// Detect DNS tunneling by analyzing query patterns.
pub fn detect_dns_tunnel(queries: &[&str]) -> bool {
    if queries.len() < 10 { return false; }

    let avg_len = queries.iter().map(|q| q.len()).sum::<usize>() as f64 / queries.len() as f64;
    let high_entropy = queries.iter().filter(|q| q.len() > 50).count();

    avg_len > 30.0 || high_entropy > queries.len() / 3
}

/// Classify an IP as internal or external.
pub fn is_internal_ip(ip: &str) -> bool {
    if let Ok(addr) = ip.parse::<IpAddr>() {
        match addr {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                octets[0] == 10
                    || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                    || (octets[0] == 192 && octets[1] == 168)
                    || octets[0] == 127
            }
            IpAddr::V6(v6) => v6.is_loopback(),
        }
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_port_scan_detection() {
        let mut detector = PortScanDetector::new(5, 60);
        for port in 1..=4 {
            assert!(!detector.record_connection("10.0.0.1", port));
        }
        assert!(detector.record_connection("10.0.0.1", 5));
    }

    #[test]
    fn test_dns_tunnel_detection() {
        let normal = vec!["google.com", "example.com", "test.org"];
        assert!(!detect_dns_tunnel(&normal));

        let suspicious: Vec<&str> = (0..20)
            .map(|_| "aGVsbG8gd29ybGQgdGhpcyBpcyBhIHZlcnkgbG9uZyBkbnMgcXVlcnkgdGhhdCBsb29rcyBsaWtlIHR1bm5lbGluZw.evil.com")
            .collect();
        assert!(detect_dns_tunnel(&suspicious));
    }

    #[test]
    fn test_internal_ip() {
        assert!(is_internal_ip("10.0.0.1"));
        assert!(is_internal_ip("192.168.1.1"));
        assert!(is_internal_ip("172.16.0.1"));
        assert!(!is_internal_ip("8.8.8.8"));
    }
}

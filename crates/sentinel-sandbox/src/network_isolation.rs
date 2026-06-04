//! Network isolation — controls sandbox network access and captures all traffic.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Network isolation policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationPolicy {
    /// Allow DNS resolution.
    pub allow_dns: bool,
    /// Simulated DNS responses.
    pub dns_overrides: HashMap<String, String>,
    /// Allowed outbound IPs (empty = block all).
    pub allowed_outbound: Vec<String>,
    /// Blocked outbound IPs.
    pub blocked_outbound: Vec<String>,
    /// Capture all traffic.
    pub capture_traffic: bool,
    /// Maximum outbound bandwidth (bytes/sec, 0 = unlimited).
    pub max_bandwidth: u64,
    /// Fake internet services.
    pub fake_services: Vec<FakeService>,
}

/// A fake service for simulated network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FakeService {
    /// Service name.
    pub name: String,
    /// Listen port.
    pub port: u16,
    /// Protocol.
    pub protocol: String,
    /// Response to connections.
    pub response: String,
}

/// Captured network traffic from sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedTraffic {
    /// Source.
    pub src: String,
    /// Destination.
    pub dst: String,
    /// Protocol.
    pub protocol: String,
    /// Port.
    pub port: u16,
    /// Payload size (bytes).
    pub size: u64,
    /// DNS query if applicable.
    pub dns_query: Option<String>,
    /// HTTP URL if applicable.
    pub http_url: Option<String>,
    /// Classification.
    pub classification: TrafficClassification,
}

/// Classification of captured traffic.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TrafficClassification {
    /// Benign traffic.
    Benign,
    /// Command and control communication.
    C2Communication,
    /// Data exfiltration attempt.
    Exfiltration,
    /// DNS tunneling.
    DnsTunneling,
    /// Exploit delivery.
    ExploitDelivery,
    /// Lateral movement.
    LateralMovement,
    /// Unknown/unclassified.
    Unknown,
}

impl IsolationPolicy {
    /// Fully isolated — no network access.
    pub fn full_isolation() -> Self {
        Self {
            allow_dns: false,
            dns_overrides: HashMap::new(),
            allowed_outbound: Vec::new(),
            blocked_outbound: Vec::new(),
            capture_traffic: true,
            max_bandwidth: 0,
            fake_services: Vec::new(),
        }
    }

    /// Simulated internet — fake DNS, fake HTTP.
    pub fn simulated_internet() -> Self {
        let mut dns = HashMap::new();
        dns.insert("*.com".to_string(), "10.99.99.1".to_string());
        dns.insert("*.org".to_string(), "10.99.99.2".to_string());
        dns.insert("*.net".to_string(), "10.99.99.3".to_string());

        Self {
            allow_dns: true,
            dns_overrides: dns,
            allowed_outbound: vec!["10.99.99.0/24".to_string()],
            blocked_outbound: Vec::new(),
            capture_traffic: true,
            max_bandwidth: 1_048_576, // 1 MB/s
            fake_services: vec![
                FakeService { name: "HTTP".to_string(), port: 80, protocol: "tcp".to_string(), response: "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n".to_string() },
                FakeService { name: "HTTPS".to_string(), port: 443, protocol: "tcp".to_string(), response: "TLS handshake simulation".to_string() },
                FakeService { name: "DNS".to_string(), port: 53, protocol: "udp".to_string(), response: "Simulated DNS response".to_string() },
            ],
        }
    }

    /// Check if outbound connection is allowed.
    pub fn is_allowed(&self, dest_ip: &str) -> bool {
        if self.allowed_outbound.is_empty() && self.blocked_outbound.is_empty() {
            return false; // Default deny
        }

        if self.blocked_outbound.iter().any(|b| cidr_matches(b, dest_ip)) {
            return false;
        }

        if self.allowed_outbound.is_empty() {
            return true;
        }

        self.allowed_outbound.iter().any(|a| cidr_matches(a, dest_ip))
    }
}

fn cidr_matches(cidr: &str, ip: &str) -> bool {
    if let Some((network, prefix_str)) = cidr.split_once('/') {
        let prefix: u32 = prefix_str.parse().unwrap_or(32);
        let net_parts: Vec<u32> = network.split('.').filter_map(|p| p.parse().ok()).collect();
        let ip_parts: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
        if net_parts.len() != 4 || ip_parts.len() != 4 { return false; }
        let net_u32 = (net_parts[0] << 24) | (net_parts[1] << 16) | (net_parts[2] << 8) | net_parts[3];
        let ip_u32 = (ip_parts[0] << 24) | (ip_parts[1] << 16) | (ip_parts[2] << 8) | ip_parts[3];
        let mask = if prefix == 0 { 0 } else { !((1u32 << (32 - prefix)) - 1) };
        (net_u32 & mask) == (ip_u32 & mask)
    } else {
        cidr == ip
    }
}

/// Detect C2 communication patterns in captured traffic.
pub fn detect_c2_patterns(traffic: &[CapturedTraffic]) -> Vec<String> {
    let mut findings = Vec::new();

    // Check for periodic beaconing
    let outbound: Vec<_> = traffic.iter().filter(|t| !t.dst.starts_with("10.")).collect();
    if outbound.len() > 10 {
        findings.push("High volume of outbound connections detected".to_string());
    }

    // Check for DNS tunneling
    let dns_queries: Vec<_> = traffic.iter().filter_map(|t| t.dns_query.as_ref()).collect();
    let long_queries = dns_queries.iter().filter(|q| q.len() > 50).count();
    if long_queries > 5 {
        findings.push("Possible DNS tunneling — unusually long DNS queries".to_string());
    }

    // Check for unusual ports
    let unusual_ports: Vec<_> = traffic.iter().filter(|t| t.port > 10000 && t.protocol == "tcp").collect();
    if unusual_ports.len() > 5 {
        findings.push("Connections to unusual high ports detected".to_string());
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_full_isolation() {
        let policy = IsolationPolicy::full_isolation();
        assert!(!policy.allow_dns);
        assert!(!policy.is_allowed("8.8.8.8"));
    }

    #[test]
    fn test_simulated_internet() {
        let policy = IsolationPolicy::simulated_internet();
        assert!(policy.allow_dns);
        assert!(policy.is_allowed("10.99.99.1"));
        assert!(!policy.is_allowed("8.8.8.8"));
    }

    #[test]
    fn test_c2_detection() {
        let traffic: Vec<CapturedTraffic> = (0..15).map(|i| CapturedTraffic {
            src: "10.0.0.1".to_string(),
            dst: "1.2.3.4".to_string(),
            protocol: "tcp".to_string(),
            port: 443,
            size: 256,
            dns_query: None,
            http_url: None,
            classification: TrafficClassification::Unknown,
        }).collect();
        let findings = detect_c2_patterns(&traffic);
        assert!(!findings.is_empty());
    }
}

//! Kernel-level network monitoring — packet-level visibility for threat detection.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Kernel-captured network event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelNetEvent {
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// PID that generated the traffic.
    pub pid: u32,
    /// Process name.
    pub comm: String,
    /// Source IP.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination IP.
    pub dst_ip: String,
    /// Destination port.
    pub dst_port: u16,
    /// Protocol (TCP/UDP/ICMP).
    pub protocol: String,
    /// Bytes sent.
    pub bytes_sent: u64,
    /// Bytes received.
    pub bytes_recv: u64,
    /// Connection state.
    pub state: ConnectionState,
}

/// TCP connection states.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConnectionState {
    /// New connection.
    New,
    /// Established.
    Established,
    /// Closing.
    Closing,
    /// Closed.
    Closed,
    /// Reset.
    Reset,
}

/// Detect covert channels in network traffic.
pub fn detect_covert_channels(events: &[KernelNetEvent]) -> Vec<String> {
    let mut findings = Vec::new();

    // ICMP tunneling
    let icmp_events: Vec<_> = events.iter().filter(|e| e.protocol == "ICMP").collect();
    if icmp_events.len() > 50 {
        let total_bytes: u64 = icmp_events.iter().map(|e| e.bytes_sent + e.bytes_recv).sum();
        if total_bytes > 10_000 {
            findings.push(format!("Possible ICMP tunneling: {total_bytes} bytes across {} ICMP packets", icmp_events.len()));
        }
    }

    // DNS tunneling (high volume to port 53)
    let dns_events: Vec<_> = events.iter().filter(|e| e.dst_port == 53).collect();
    if dns_events.len() > 100 {
        let total_dns_bytes: u64 = dns_events.iter().map(|e| e.bytes_sent).sum();
        if total_dns_bytes > 50_000 {
            findings.push(format!("Possible DNS tunneling: {total_dns_bytes} bytes sent via DNS"));
        }
    }

    findings
}

/// Detect data exfiltration patterns.
pub fn detect_exfiltration(events: &[KernelNetEvent], threshold_bytes: u64) -> Vec<String> {
    let mut findings = Vec::new();
    let mut outbound: std::collections::HashMap<String, u64> = std::collections::HashMap::new();

    for event in events {
        *outbound.entry(event.dst_ip.clone()).or_default() += event.bytes_sent;
    }

    for (ip, bytes) in &outbound {
        if *bytes > threshold_bytes {
            findings.push(format!("High outbound traffic to {ip}: {bytes} bytes — possible exfiltration"));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_covert_channel_icmp() {
        let events: Vec<KernelNetEvent> = (0..60).map(|_| KernelNetEvent {
            timestamp: Utc::now(), pid: 100, comm: "evil".into(),
            src_ip: "10.0.0.1".into(), src_port: 0,
            dst_ip: "1.2.3.4".into(), dst_port: 0,
            protocol: "ICMP".into(), bytes_sent: 500, bytes_recv: 0,
            state: ConnectionState::New,
        }).collect();
        let findings = detect_covert_channels(&events);
        assert!(!findings.is_empty());
    }

    #[test]
    fn test_exfiltration() {
        let events = vec![KernelNetEvent {
            timestamp: Utc::now(), pid: 100, comm: "scp".into(),
            src_ip: "10.0.0.1".into(), src_port: 12345,
            dst_ip: "evil.com".into(), dst_port: 22,
            protocol: "TCP".into(), bytes_sent: 100_000_000, bytes_recv: 1000,
            state: ConnectionState::Established,
        }];
        let findings = detect_exfiltration(&events, 1_000_000);
        assert!(!findings.is_empty());
    }
}

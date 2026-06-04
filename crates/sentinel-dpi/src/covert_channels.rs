//! Covert channel detection — DNS tunneling, ICMP tunneling, steganography.

use serde::{Deserialize, Serialize};

/// Covert channel type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CovertChannelType {
    /// DNS tunneling (data encoded in DNS queries).
    DnsTunnel,
    /// ICMP tunneling (data in ICMP payloads).
    IcmpTunnel,
    /// HTTP header covert channel.
    HttpHeader,
    /// Timing-based covert channel.
    TimingChannel,
    /// Steganography (data hidden in images/files).
    Steganography,
    /// Protocol tunneling (protocol inside protocol).
    ProtocolTunnel,
}

/// Covert channel detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CovertChannelFinding {
    /// Channel type.
    pub channel_type: CovertChannelType,
    /// Confidence (0-1).
    pub confidence: f64,
    /// Evidence.
    pub evidence: Vec<String>,
    /// Estimated bandwidth (bytes/sec).
    pub estimated_bandwidth: f64,
}

/// Detect DNS tunneling from query patterns.
pub fn detect_dns_tunneling(queries: &[&str]) -> Option<CovertChannelFinding> {
    if queries.len() < 10 { return None; }

    let avg_len: f64 = queries.iter().map(|q| q.len() as f64).sum::<f64>() / queries.len() as f64;
    let long_queries = queries.iter().filter(|q| q.len() > 50).count();
    let entropy_sum: f64 = queries.iter().map(|q| string_entropy(q)).sum::<f64>();
    let avg_entropy = entropy_sum / queries.len() as f64;

    let mut evidence = Vec::new();
    let mut score: f64 = 0.0;

    if avg_len > 30.0 { score += 0.3; evidence.push(format!("Average query length: {avg_len:.1}")); }
    if long_queries > queries.len() / 4 { score += 0.3; evidence.push(format!("{long_queries} queries > 50 chars")); }
    if avg_entropy > 3.5 { score += 0.3; evidence.push(format!("High average entropy: {avg_entropy:.2}")); }

    if score > 0.5 {
        Some(CovertChannelFinding {
            channel_type: CovertChannelType::DnsTunnel,
            confidence: score.min(0.95),
            evidence,
            estimated_bandwidth: avg_len * queries.len() as f64 / 60.0,
        })
    } else { None }
}

/// Detect ICMP tunneling from payload sizes.
pub fn detect_icmp_tunneling(payload_sizes: &[usize]) -> Option<CovertChannelFinding> {
    if payload_sizes.len() < 20 { return None; }

    let large_payloads = payload_sizes.iter().filter(|&&s| s > 64).count();
    let ratio = large_payloads as f64 / payload_sizes.len() as f64;

    if ratio > 0.5 {
        Some(CovertChannelFinding {
            channel_type: CovertChannelType::IcmpTunnel,
            confidence: ratio.min(0.9),
            evidence: vec![format!("{large_payloads}/{} packets have large payloads", payload_sizes.len())],
            estimated_bandwidth: payload_sizes.iter().sum::<usize>() as f64 / 60.0,
        })
    } else { None }
}

fn string_entropy(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let mut freq = [0u32; 256];
    for b in s.bytes() { freq[b as usize] += 1; }
    let len = s.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_tunnel_detection() {
        let queries: Vec<&str> = (0..30)
            .map(|_| "aGVsbG8gd29ybGQgdGhpcyBpcyBlbmNvZGVkIGRhdGEgZm9yIHR1bm5lbGluZw.evil.com")
            .collect();
        let result = detect_dns_tunneling(&queries);
        assert!(result.is_some());
        assert_eq!(result.unwrap().channel_type, CovertChannelType::DnsTunnel);
    }

    #[test]
    fn test_normal_dns() {
        let queries = vec!["google.com", "example.org", "test.net"];
        assert!(detect_dns_tunneling(&queries).is_none());
    }

    #[test]
    fn test_icmp_tunnel() {
        let sizes: Vec<usize> = (0..30).map(|_| 500).collect();
        let result = detect_icmp_tunneling(&sizes);
        assert!(result.is_some());
    }
}

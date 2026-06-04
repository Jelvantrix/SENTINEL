use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// Network behavior radar — monitors network patterns and detects
/// anomalous communication patterns across the environment.
pub struct NetworkRadar {
    flow_records: Vec<FlowRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRecord {
    pub flow_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub bytes_total: u64,
    pub packets: u32,
    pub duration_ms: u64,
    pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSummary {
    pub total_flows: usize,
    pub unique_sources: usize,
    pub unique_destinations: usize,
    pub total_bytes: u64,
    pub top_talkers: Vec<(String, u64)>,
    pub top_destinations: Vec<(String, u64)>,
    pub unusual_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsAnomaly {
    pub query: String,
    pub anomaly_type: DnsAnomalyType,
    pub confidence: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsAnomalyType {
    HighEntropy,
    LongSubdomain,
    UnusualTld,
    DgaLikely,
}

impl NetworkRadar {
    pub fn new() -> Self {
        Self {
            flow_records: Vec::new(),
        }
    }

    pub fn add_flow(&mut self, flow: FlowRecord) {
        self.flow_records.push(flow);
    }

    /// Generate network summary
    pub fn summary(&self) -> NetworkSummary {
        let mut src_bytes: HashMap<&str, u64> = HashMap::new();
        let mut dst_bytes: HashMap<&str, u64> = HashMap::new();
        let mut total_bytes: u64 = 0;
        let mut dst_ports = std::collections::HashSet::new();

        for flow in &self.flow_records {
            *src_bytes.entry(&flow.src_ip).or_insert(0) += flow.bytes_total;
            *dst_bytes.entry(&flow.dst_ip).or_insert(0) += flow.bytes_total;
            total_bytes += flow.bytes_total;
            dst_ports.insert(flow.dst_port);
        }

        let mut top_talkers: Vec<_> = src_bytes
            .into_iter()
            .map(|(ip, bytes)| (ip.to_string(), bytes))
            .collect();
        top_talkers.sort_by(|a, b| b.1.cmp(&a.1));
        top_talkers.truncate(10);

        let mut top_dests: Vec<_> = dst_bytes
            .into_iter()
            .map(|(ip, bytes)| (ip.to_string(), bytes))
            .collect();
        top_dests.sort_by(|a, b| b.1.cmp(&a.1));
        top_dests.truncate(10);

        // Flag unusual ports (not in common set)
        let common_ports: std::collections::HashSet<u16> = [
            22, 53, 80, 443, 445, 993, 995, 3389, 8080, 8443,
        ].iter().cloned().collect();
        let unusual: Vec<u16> = dst_ports
            .into_iter()
            .filter(|p| !common_ports.contains(p))
            .collect();

        let unique_srcs: std::collections::HashSet<_> = self.flow_records.iter().map(|f| &f.src_ip).collect();
        let unique_dsts: std::collections::HashSet<_> = self.flow_records.iter().map(|f| &f.dst_ip).collect();

        NetworkSummary {
            total_flows: self.flow_records.len(),
            unique_sources: unique_srcs.len(),
            unique_destinations: unique_dsts.len(),
            total_bytes,
            top_talkers,
            top_destinations: top_dests,
            unusual_ports: unusual,
        }
    }

    /// Detect DNS anomalies (DGA-like domains, high entropy, tunneling)
    pub fn check_dns_anomalies(&self, queries: &[String]) -> Vec<DnsAnomaly> {
        let mut anomalies = Vec::new();

        for query in queries {
            let parts: Vec<&str> = query.split('.').collect();

            // Check for long subdomains (possible DNS tunneling)
            if let Some(subdomain) = parts.first() {
                if subdomain.len() > 30 {
                    anomalies.push(DnsAnomaly {
                        query: query.clone(),
                        anomaly_type: DnsAnomalyType::LongSubdomain,
                        confidence: 0.7,
                        description: format!(
                            "Unusually long subdomain ({} chars) — possible DNS tunneling",
                            subdomain.len()
                        ),
                    });
                }
            }

            // Check entropy of the domain (DGA detection)
            let entropy = Self::shannon_entropy(query);
            if entropy > 4.0 {
                anomalies.push(DnsAnomaly {
                    query: query.clone(),
                    anomaly_type: DnsAnomalyType::HighEntropy,
                    confidence: ((entropy - 4.0) / 2.0).min(1.0),
                    description: format!(
                        "High entropy domain ({:.2}) — possible DGA",
                        entropy
                    ),
                });
            }
        }

        anomalies
    }

    fn shannon_entropy(s: &str) -> f64 {
        let mut freq = HashMap::new();
        for c in s.chars() {
            *freq.entry(c).or_insert(0u32) += 1;
        }
        let len = s.len() as f64;
        freq.values()
            .map(|&count| {
                let p = count as f64 / len;
                -p * p.log2()
            })
            .sum()
    }

    pub fn flow_count(&self) -> usize {
        self.flow_records.len()
    }
}

impl Default for NetworkRadar {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_summary() {
        let mut radar = NetworkRadar::new();

        radar.add_flow(FlowRecord {
            flow_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            src_ip: "192.168.1.10".to_string(),
            src_port: 49152,
            dst_ip: "93.184.216.34".to_string(),
            dst_port: 443,
            protocol: "tcp".to_string(),
            bytes_total: 1024,
            packets: 10,
            duration_ms: 500,
            hostname: "host1".to_string(),
        });

        let summary = radar.summary();
        assert_eq!(summary.total_flows, 1);
        assert_eq!(summary.unique_sources, 1);
    }

    #[test]
    fn test_dns_anomaly_detection() {
        let radar = NetworkRadar::new();

        let queries = vec![
            "normal.example.com".to_string(),
            "asdkfjhwekjrhwekjrhwekjrhwekjrhwekrjh.evil.com".to_string(), // Long subdomain
            "x8k2m9p4q7w3.bad.com".to_string(), // High entropy
        ];

        let anomalies = radar.check_dns_anomalies(&queries);
        assert!(!anomalies.is_empty());
    }
}

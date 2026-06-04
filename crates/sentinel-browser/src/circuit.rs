use crate::{CircuitHop, SecurityLevel};
use serde::{Deserialize, Serialize};

/// Relay node in the network
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayNode {
    pub id: String,
    pub country: String,
    pub city: String,
    pub bandwidth_mbps: f64,
    pub trust_score: f64,
    pub uptime_pct: f64,
    pub supports_v3: bool,
}

/// Circuit builder — constructs multi-hop encrypted paths
#[derive(Debug)]
pub struct CircuitBuilder {
    pub min_hops: usize,
    pub avoid_countries: Vec<String>,
    pub require_diversity: bool,
}

impl CircuitBuilder {
    pub fn new(security_level: SecurityLevel) -> Self {
        Self {
            min_hops: security_level.circuit_hops(),
            avoid_countries: vec![],
            require_diversity: true,
        }
    }

    pub fn avoid_country(mut self, country: &str) -> Self {
        self.avoid_countries.push(country.to_string());
        self
    }
}

/// Available relay locations for circuit construction
const RELAY_LOCATIONS: &[(&str, &str, f64)] = &[
    ("CH", "Zurich", 850.0),
    ("IS", "Reykjavik", 420.0),
    ("RO", "Bucharest", 1200.0),
    ("NL", "Amsterdam", 2400.0),
    ("SE", "Stockholm", 1800.0),
    ("NO", "Oslo", 640.0),
    ("LU", "Luxembourg", 560.0),
    ("SG", "Singapore", 3200.0),
    ("JP", "Tokyo", 1600.0),
    ("CA", "Montreal", 980.0),
    ("DE", "Frankfurt", 4800.0),
    ("CZ", "Prague", 720.0),
    ("FI", "Helsinki", 380.0),
    ("PT", "Lisbon", 540.0),
    ("BR", "São Paulo", 680.0),
    ("AU", "Sydney", 900.0),
    ("NZ", "Auckland", 320.0),
    ("KR", "Seoul", 1400.0),
    ("TW", "Taipei", 760.0),
];

/// Generate a circuit with the specified security level
pub fn generate_circuit(level: SecurityLevel) -> Vec<CircuitHop> {
    let hop_count = level.circuit_hops();
    let encryption = match level {
        SecurityLevel::Standard => "AES-256-GCM",
        SecurityLevel::Hardened => "X25519 + AES-256-GCM",
        SecurityLevel::Maximum => "X25519 + ChaCha20-Poly1305 + AES-256-GCM",
        SecurityLevel::Paranoid => "X25519 + ChaCha20 + AES-256-GCM + Camellia-256",
    };

    RELAY_LOCATIONS
        .iter()
        .take(hop_count)
        .enumerate()
        .map(|(i, (country, city, bw))| CircuitHop {
            node_id: format!("relay-{:04x}", i * 0x1a3b + 0x0f2e),
            country: country.to_string(),
            city: city.to_string(),
            encryption: encryption.to_string(),
            latency_ms: 15 + (i as u64 * 12),
            bandwidth_mbps: *bw / 1000.0,
            trust_score: 0.95 - (i as f64 * 0.02),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_circuit_generation() {
        let hops = generate_circuit(SecurityLevel::Standard);
        assert_eq!(hops.len(), 3);
        let hops = generate_circuit(SecurityLevel::Paranoid);
        assert_eq!(hops.len(), 9);
    }

    #[test]
    fn test_circuit_diversity() {
        let hops = generate_circuit(SecurityLevel::Maximum);
        let countries: Vec<&str> = hops.iter().map(|h| h.country.as_str()).collect();
        let unique: std::collections::HashSet<&&str> = countries.iter().collect();
        assert_eq!(unique.len(), countries.len(), "Each hop should be in a different country");
    }

    #[test]
    fn test_circuit_builder() {
        let builder = CircuitBuilder::new(SecurityLevel::Hardened)
            .avoid_country("US");
        assert_eq!(builder.min_hops, 5);
        assert!(builder.avoid_countries.contains(&"US".to_string()));
    }
}

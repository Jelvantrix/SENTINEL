use serde::{Deserialize, Serialize};

/// Traffic analysis resistance configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficConfig {
    pub constant_rate_padding: bool,
    pub packet_size_normalization: bool,
    pub timing_jitter: bool,
    pub jitter_range_ms: (u64, u64),
    pub decoy_generation: bool,
    pub decoy_pattern: DecoyPattern,
    pub burst_protection: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum DecoyPattern {
    Random,
    BrowsingSimulation,
    ConstantRate,
    Adaptive,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        Self {
            constant_rate_padding: true,
            packet_size_normalization: true,
            timing_jitter: true,
            jitter_range_ms: (5, 50),
            decoy_generation: false,
            decoy_pattern: DecoyPattern::Adaptive,
            burst_protection: true,
        }
    }
}

/// Traffic statistics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficStats {
    pub real_bytes_sent: u64,
    pub real_bytes_received: u64,
    pub padding_bytes_sent: u64,
    pub decoy_bytes_sent: u64,
    pub normalized_packets: u64,
    pub timing_jitters_applied: u64,
}

impl TrafficStats {
    pub fn overhead_ratio(&self) -> f64 {
        if self.real_bytes_sent == 0 {
            return 0.0;
        }
        (self.padding_bytes_sent + self.decoy_bytes_sent) as f64 / self.real_bytes_sent as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_traffic_config() {
        let config = TrafficConfig::default();
        assert!(config.constant_rate_padding);
        assert!(config.packet_size_normalization);
        assert!(config.timing_jitter);
    }

    #[test]
    fn test_traffic_stats_overhead() {
        let stats = TrafficStats {
            real_bytes_sent: 1000,
            real_bytes_received: 2000,
            padding_bytes_sent: 500,
            decoy_bytes_sent: 200,
            normalized_packets: 50,
            timing_jitters_applied: 30,
        };
        assert!((stats.overhead_ratio() - 0.7).abs() < 0.01);
    }
}

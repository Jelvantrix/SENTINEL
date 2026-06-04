use serde::{Deserialize, Serialize};

/// Site isolation — each domain runs in its own security context
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationConfig {
    pub per_domain_process: bool,
    pub cookie_partitioning: bool,
    pub storage_partitioning: bool,
    pub cache_partitioning: bool,
    pub network_partitioning: bool,
    pub cross_origin_opener_policy: bool,
    pub cross_origin_embedder_policy: bool,
    pub cross_origin_resource_policy: bool,
}

impl Default for IsolationConfig {
    fn default() -> Self {
        Self {
            per_domain_process: true,
            cookie_partitioning: true,
            storage_partitioning: true,
            cache_partitioning: true,
            network_partitioning: true,
            cross_origin_opener_policy: true,
            cross_origin_embedder_policy: true,
            cross_origin_resource_policy: true,
        }
    }
}

impl IsolationConfig {
    pub fn isolation_score(&self) -> f64 {
        let total = 8.0;
        let enabled = [
            self.per_domain_process, self.cookie_partitioning, self.storage_partitioning,
            self.cache_partitioning, self.network_partitioning,
            self.cross_origin_opener_policy, self.cross_origin_embedder_policy,
            self.cross_origin_resource_policy,
        ].iter().filter(|&&v| v).count() as f64;
        enabled / total * 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_isolation() {
        let config = IsolationConfig::default();
        assert_eq!(config.isolation_score(), 100.0);
    }
}

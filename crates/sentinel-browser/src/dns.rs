use serde::{Deserialize, Serialize};

/// Secure DNS resolver with DoH and DNSSEC
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureDnsConfig {
    pub mode: DnsMode,
    pub providers: Vec<DnsProvider>,
    pub dnssec_validation: bool,
    pub cache_enabled: bool,
    pub block_malicious: bool,
    pub log_queries: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsMode {
    DnsOverHttps,
    DnsOverTls,
    DnsOverQuic,
    Oblivious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProvider {
    pub name: String,
    pub url: String,
    pub supports_dnssec: bool,
    pub no_logging: bool,
    pub country: String,
}

impl Default for SecureDnsConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::DnsOverHttps,
            providers: vec![
                DnsProvider {
                    name: "Quad9".into(),
                    url: "https://dns.quad9.net/dns-query".into(),
                    supports_dnssec: true,
                    no_logging: true,
                    country: "CH".into(),
                },
                DnsProvider {
                    name: "Mullvad DNS".into(),
                    url: "https://dns.mullvad.net/dns-query".into(),
                    supports_dnssec: true,
                    no_logging: true,
                    country: "SE".into(),
                },
                DnsProvider {
                    name: "SENTINEL Internal".into(),
                    url: "https://sentinel-dns.local/dns-query".into(),
                    supports_dnssec: true,
                    no_logging: true,
                    country: "LOCAL".into(),
                },
            ],
            dnssec_validation: true,
            cache_enabled: false,
            block_malicious: true,
            log_queries: false,
        }
    }
}

impl SecureDnsConfig {
    pub fn active_provider(&self) -> Option<&DnsProvider> {
        self.providers.first()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_dns_config() {
        let config = SecureDnsConfig::default();
        assert_eq!(config.mode, DnsMode::DnsOverHttps);
        assert!(config.dnssec_validation);
        assert!(!config.cache_enabled);
        assert!(config.providers.len() >= 3);
    }

    #[test]
    fn test_providers_no_logging() {
        let config = SecureDnsConfig::default();
        assert!(config.providers.iter().all(|p| p.no_logging));
    }
}

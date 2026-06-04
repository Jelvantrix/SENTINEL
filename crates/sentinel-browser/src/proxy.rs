use serde::{Deserialize, Serialize};

/// Proxy chain configuration for multi-layer routing
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyChain {
    pub proxies: Vec<ProxyNode>,
    pub rotation_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNode {
    pub protocol: ProxyProtocol,
    pub country: String,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ProxyProtocol {
    Socks5,
    Https,
    Shadowsocks,
    WireGuard,
    Obfs4,
}

impl ProxyChain {
    pub fn default_chain() -> Self {
        Self {
            proxies: vec![
                ProxyNode { protocol: ProxyProtocol::WireGuard, country: "CH".into(), encrypted: true },
                ProxyNode { protocol: ProxyProtocol::Obfs4, country: "IS".into(), encrypted: true },
                ProxyNode { protocol: ProxyProtocol::Shadowsocks, country: "RO".into(), encrypted: true },
            ],
            rotation_interval_secs: 300,
        }
    }

    pub fn depth(&self) -> usize {
        self.proxies.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proxy_chain() {
        let chain = ProxyChain::default_chain();
        assert_eq!(chain.depth(), 3);
        assert!(chain.proxies.iter().all(|p| p.encrypted));
    }
}

//! Adaptive firewall — dynamically adjust firewall rules based on threat intelligence.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Firewall rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    /// Rule ID.
    pub rule_id: String,
    /// Source IP/CIDR.
    pub source: String,
    /// Destination IP/CIDR.
    pub destination: String,
    /// Port.
    pub port: Option<u16>,
    /// Protocol.
    pub protocol: String,
    /// Action.
    pub action: FirewallAction,
    /// Reason this rule was created.
    pub reason: String,
    /// When this rule was created.
    pub created_at: DateTime<Utc>,
    /// Auto-expire after (seconds).
    pub ttl_secs: Option<u64>,
}

/// Firewall actions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FirewallAction { Allow, Block, RateLimit, Log }

/// Generate blocking rules from threat intelligence.
pub fn generate_block_rules(threat_ips: &[(&str, &str)]) -> Vec<FirewallRule> {
    threat_ips.iter().enumerate().map(|(i, (ip, reason))| {
        FirewallRule {
            rule_id: format!("auto-{i}"),
            source: ip.to_string(), destination: "*".into(),
            port: None, protocol: "any".into(),
            action: FirewallAction::Block,
            reason: reason.to_string(),
            created_at: Utc::now(),
            ttl_secs: Some(86400), // 24h auto-expire
        }
    }).collect()
}

/// Generate rate limiting rules for suspicious sources.
pub fn generate_rate_limit_rules(sources: &[&str]) -> Vec<FirewallRule> {
    sources.iter().enumerate().map(|(i, ip)| {
        FirewallRule {
            rule_id: format!("rate-{i}"),
            source: ip.to_string(), destination: "*".into(),
            port: None, protocol: "any".into(),
            action: FirewallAction::RateLimit,
            reason: "Suspicious activity rate limited".into(),
            created_at: Utc::now(),
            ttl_secs: Some(3600),
        }
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_block_rules() {
        let threats = vec![("1.2.3.4", "Port scan"), ("5.6.7.8", "Brute force")];
        let rules = generate_block_rules(&threats);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, FirewallAction::Block);
    }

    #[test]
    fn test_rate_limit() {
        let sources = vec!["10.0.0.100", "10.0.0.200"];
        let rules = generate_rate_limit_rules(&sources);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, FirewallAction::RateLimit);
    }
}

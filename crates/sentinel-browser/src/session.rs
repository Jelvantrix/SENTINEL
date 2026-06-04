use crate::BrowserConfig;
use serde::{Deserialize, Serialize};

/// A secure browsing session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowsingSession {
    pub id: String,
    pub url: String,
    pub security_level: String,
    pub circuit_hops: usize,
    pub encryption_layers: usize,
    pub started_at: String,
    pub tabs: Vec<Tab>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tab {
    pub id: String,
    pub url: String,
    pub title: String,
    pub isolated: bool,
}

impl BrowsingSession {
    pub fn new(url: &str, config: &BrowserConfig) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            url: url.to_string(),
            security_level: format!("{:?}", config.security_level),
            circuit_hops: config.security_level.circuit_hops(),
            encryption_layers: config.security_level.encryption_layers(),
            started_at: chrono::Utc::now().to_rfc3339(),
            tabs: vec![Tab {
                id: uuid::Uuid::new_v4().to_string(),
                url: url.to_string(),
                title: "New Tab".to_string(),
                isolated: true,
            }],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_creation() {
        let config = BrowserConfig::default();
        let session = BrowsingSession::new("https://example.com", &config);
        assert!(!session.id.is_empty());
        assert_eq!(session.tabs.len(), 1);
        assert!(session.tabs[0].isolated);
    }
}

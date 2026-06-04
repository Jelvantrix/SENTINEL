//! Browser forensics — extract artifacts from Chrome, Firefox, and Safari.
//! Detects history clearing, suspicious extensions, and download patterns.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Aggregated browser artifacts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserArtifacts {
    pub browser_type: BrowserType,
    pub profile_path: PathBuf,
    pub history_entries: Vec<HistoryEntry>,
    pub downloads: Vec<DownloadEntry>,
    pub extensions: Vec<ExtensionInfo>,
    pub cookies_count: usize,
    pub extracted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BrowserType {
    Chrome,
    Firefox,
    Edge,
    Safari,
    Unknown,
}

/// A single history entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub url: String,
    pub title: Option<String>,
    pub visit_time: DateTime<Utc>,
    pub visit_count: u32,
    pub transition_type: Option<String>,
}

/// A download record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadEntry {
    pub url: String,
    pub target_path: PathBuf,
    pub start_time: DateTime<Utc>,
    pub end_time: Option<DateTime<Utc>>,
    pub file_size: u64,
    pub mime_type: Option<String>,
    pub danger_type: Option<String>,
}

/// Browser extension metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub permissions: Vec<String>,
    pub install_time: Option<DateTime<Utc>>,
    pub update_url: Option<String>,
}

/// History clearing indicator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClearingIndicator {
    pub browser: BrowserType,
    pub indicator_type: ClearingType,
    pub gap_start: Option<DateTime<Utc>>,
    pub gap_end: Option<DateTime<Utc>>,
    pub confidence: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClearingType {
    TimelineGap,
    EmptyHistory,
    RecentClearing,
    SelectiveClearing,
}

/// Suspicious extension detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspiciousExtension {
    pub extension: ExtensionInfo,
    pub risk_factors: Vec<String>,
    pub risk_score: f64,
}

/// Browser forensics engine.
pub struct BrowserForensics;

impl BrowserForensics {
    pub fn new() -> Self {
        Self
    }

    /// Detect if browser history has been cleared.
    pub fn detect_history_clearing(
        &self,
        artifacts: &BrowserArtifacts,
    ) -> Option<ClearingIndicator> {
        if artifacts.history_entries.is_empty() {
            return Some(ClearingIndicator {
                browser: artifacts.browser_type.clone(),
                indicator_type: ClearingType::EmptyHistory,
                gap_start: None,
                gap_end: None,
                confidence: 0.7,
                description: "Browser history is completely empty".to_string(),
            });
        }

        // Check for timeline gaps (>24 hours with no activity for active browser)
        let mut sorted: Vec<&HistoryEntry> = artifacts.history_entries.iter().collect();
        sorted.sort_by_key(|e| e.visit_time);

        for window in sorted.windows(2) {
            let gap = window[1].visit_time - window[0].visit_time;
            if gap.num_hours() > 72 {
                return Some(ClearingIndicator {
                    browser: artifacts.browser_type.clone(),
                    indicator_type: ClearingType::TimelineGap,
                    gap_start: Some(window[0].visit_time),
                    gap_end: Some(window[1].visit_time),
                    confidence: 0.5,
                    description: format!(
                        "Timeline gap of {} hours detected",
                        gap.num_hours()
                    ),
                });
            }
        }

        None
    }

    /// Identify suspicious browser extensions.
    pub fn suspicious_extensions(
        &self,
        artifacts: &BrowserArtifacts,
    ) -> Vec<SuspiciousExtension> {
        let dangerous_permissions = [
            "webRequest",
            "webRequestBlocking",
            "nativeMessaging",
            "debugger",
            "proxy",
            "cookies",
            "clipboardRead",
            "management",
        ];

        let mut suspicious = Vec::new();
        for ext in &artifacts.extensions {
            let mut risk_factors = Vec::new();
            let mut risk_score = 0.0;

            // Check for dangerous permissions
            for perm in &ext.permissions {
                if dangerous_permissions.iter().any(|dp| perm.contains(dp)) {
                    risk_factors.push(format!("Dangerous permission: {}", perm));
                    risk_score += 0.2;
                }
                if perm == "<all_urls>" || perm == "http://*/*" || perm == "https://*/*" {
                    risk_factors.push("Access to all websites".to_string());
                    risk_score += 0.3;
                }
            }

            // Check for recent install
            if let Some(install_time) = ext.install_time {
                let age = Utc::now() - install_time;
                if age.num_days() < 7 {
                    risk_factors.push("Recently installed (< 7 days)".to_string());
                    risk_score += 0.1;
                }
            }

            if risk_score > 0.3 {
                suspicious.push(SuspiciousExtension {
                    extension: ext.clone(),
                    risk_factors,
                    risk_score: f64::min(risk_score, 1.0),
                });
            }
        }

        suspicious.sort_by(|a, b| b.risk_score.partial_cmp(&a.risk_score).unwrap());
        suspicious
    }

    /// Get known Chrome profile paths.
    pub fn chrome_profile_paths() -> Vec<PathBuf> {
        vec![
            PathBuf::from("/home").join("*/.config/google-chrome/Default"),
            PathBuf::from("/home").join("*/.config/chromium/Default"),
        ]
    }

    /// Get known Firefox profile paths.
    pub fn firefox_profile_paths() -> Vec<PathBuf> {
        vec![PathBuf::from("/home").join("*/.mozilla/firefox/*.default*")]
    }
}

impl Default for BrowserForensics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_artifacts(entries: Vec<HistoryEntry>) -> BrowserArtifacts {
        BrowserArtifacts {
            browser_type: BrowserType::Chrome,
            profile_path: PathBuf::from("/tmp/test"),
            history_entries: entries,
            downloads: Vec::new(),
            extensions: Vec::new(),
            cookies_count: 0,
            extracted_at: Utc::now(),
        }
    }

    #[test]
    fn test_detect_empty_history() {
        let bf = BrowserForensics::new();
        let artifacts = make_artifacts(Vec::new());
        let result = bf.detect_history_clearing(&artifacts);
        assert!(result.is_some());
        assert_eq!(result.unwrap().indicator_type, ClearingType::EmptyHistory);
    }

    #[test]
    fn test_suspicious_extension() {
        let bf = BrowserForensics::new();
        let mut artifacts = make_artifacts(Vec::new());
        artifacts.extensions.push(ExtensionInfo {
            id: "evil-ext".to_string(),
            name: "Totally Legit Extension".to_string(),
            version: "1.0".to_string(),
            enabled: true,
            permissions: vec![
                "<all_urls>".to_string(),
                "webRequest".to_string(),
                "webRequestBlocking".to_string(),
                "cookies".to_string(),
            ],
            install_time: Some(Utc::now()),
            update_url: None,
        });
        let results = bf.suspicious_extensions(&artifacts);
        assert_eq!(results.len(), 1);
        assert!(results[0].risk_score > 0.5);
    }
}

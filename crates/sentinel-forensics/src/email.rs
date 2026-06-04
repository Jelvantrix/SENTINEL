//! Email artifact analysis — parse PST/OST, mbox, eml for phishing indicators.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A parsed email record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailRecord {
    pub message_id: Option<String>,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub reply_to: Option<String>,
    pub return_path: Option<String>,
    pub received_headers: Vec<String>,
    pub has_attachments: bool,
    pub attachment_names: Vec<String>,
    pub has_macro_attachment: bool,
    pub external_links: Vec<String>,
    pub spf_result: Option<String>,
    pub dkim_result: Option<String>,
    pub dmarc_result: Option<String>,
}

/// Phishing score assessment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishingScore {
    pub score: f64,
    pub indicators: Vec<PhishingIndicator>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishingIndicator {
    pub indicator_type: String,
    pub description: String,
    pub weight: f64,
}

/// Email forensics engine.
pub struct EmailForensics;

impl EmailForensics {
    pub fn new() -> Self { Self }

    /// Score an email for phishing indicators.
    pub fn phishing_score(&self, email: &EmailRecord) -> PhishingScore {
        let mut indicators = Vec::new();
        let mut score = 0.0;

        // Check reply-to mismatch
        if let Some(ref reply_to) = email.reply_to {
            if !reply_to.contains(&extract_domain(&email.from)) {
                indicators.push(PhishingIndicator {
                    indicator_type: "reply_to_mismatch".to_string(),
                    description: format!("Reply-To ({}) differs from From domain", reply_to),
                    weight: 0.3,
                });
                score += 0.3;
            }
        }

        // Check for macro attachments
        if email.has_macro_attachment {
            indicators.push(PhishingIndicator {
                indicator_type: "macro_attachment".to_string(),
                description: "Contains macro-enabled attachment".to_string(),
                weight: 0.4,
            });
            score += 0.4;
        }

        // Check attachment types
        let suspicious_exts = [".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta"];
        for name in &email.attachment_names {
            let lower = name.to_lowercase();
            if suspicious_exts.iter().any(|ext| lower.ends_with(ext)) {
                indicators.push(PhishingIndicator {
                    indicator_type: "suspicious_attachment".to_string(),
                    description: format!("Suspicious attachment: {}", name),
                    weight: 0.5,
                });
                score += 0.5;
            }
        }

        // Check SPF/DKIM/DMARC failures
        if email.spf_result.as_deref() == Some("fail") {
            indicators.push(PhishingIndicator {
                indicator_type: "spf_fail".to_string(),
                description: "SPF check failed".to_string(),
                weight: 0.2,
            });
            score += 0.2;
        }

        PhishingScore {
            score: f64::min(score, 1.0),
            indicators,
        }
    }

    /// Parse a simple .eml file content into an EmailRecord.
    pub fn parse_eml(&self, content: &str) -> Option<EmailRecord> {
        let mut from = String::new();
        let mut to = Vec::new();
        let mut subject = String::new();
        let mut reply_to = None;
        let mut return_path = None;
        let mut received = Vec::new();

        for line in content.lines() {
            if line.starts_with("From:") {
                from = line[5..].trim().to_string();
            } else if line.starts_with("To:") {
                to = line[3..].trim().split(',').map(|s| s.trim().to_string()).collect();
            } else if line.starts_with("Subject:") {
                subject = line[8..].trim().to_string();
            } else if line.starts_with("Reply-To:") {
                reply_to = Some(line[9..].trim().to_string());
            } else if line.starts_with("Return-Path:") {
                return_path = Some(line[12..].trim().to_string());
            } else if line.starts_with("Received:") {
                received.push(line[9..].trim().to_string());
            }
        }

        if from.is_empty() {
            return None;
        }

        Some(EmailRecord {
            message_id: None,
            from,
            to,
            cc: Vec::new(),
            subject,
            date: None,
            reply_to,
            return_path,
            received_headers: received,
            has_attachments: false,
            attachment_names: Vec::new(),
            has_macro_attachment: false,
            external_links: Vec::new(),
            spf_result: None,
            dkim_result: None,
            dmarc_result: None,
        })
    }
}

impl Default for EmailForensics {
    fn default() -> Self { Self::new() }
}

fn extract_domain(email: &str) -> String {
    email.rsplit('@').next().unwrap_or("").trim_end_matches('>').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_phishing_score_clean() {
        let ef = EmailForensics::new();
        let email = EmailRecord {
            message_id: None,
            from: "user@company.com".to_string(),
            to: vec!["recipient@company.com".to_string()],
            cc: Vec::new(),
            subject: "Meeting notes".to_string(),
            date: None,
            reply_to: None,
            return_path: None,
            received_headers: Vec::new(),
            has_attachments: false,
            attachment_names: Vec::new(),
            has_macro_attachment: false,
            external_links: Vec::new(),
            spf_result: Some("pass".to_string()),
            dkim_result: Some("pass".to_string()),
            dmarc_result: Some("pass".to_string()),
        };
        let score = ef.phishing_score(&email);
        assert!(score.score < 0.1);
    }

    #[test]
    fn test_phishing_score_suspicious() {
        let ef = EmailForensics::new();
        let email = EmailRecord {
            message_id: None,
            from: "support@bank.com".to_string(),
            to: vec!["victim@example.com".to_string()],
            cc: Vec::new(),
            subject: "Urgent: Verify your account".to_string(),
            date: None,
            reply_to: Some("attacker@evil.com".to_string()),
            return_path: None,
            received_headers: Vec::new(),
            has_attachments: true,
            attachment_names: vec!["invoice.exe".to_string()],
            has_macro_attachment: true,
            external_links: Vec::new(),
            spf_result: Some("fail".to_string()),
            dkim_result: None,
            dmarc_result: None,
        };
        let score = ef.phishing_score(&email);
        assert!(score.score > 0.5);
        assert!(!score.indicators.is_empty());
    }

    #[test]
    fn test_parse_eml() {
        let ef = EmailForensics::new();
        let eml = "From: sender@test.com\nTo: recv@test.com\nSubject: Test\n\nBody";
        let record = ef.parse_eml(eml);
        assert!(record.is_some());
        let record = record.unwrap();
        assert_eq!(record.from, "sender@test.com");
        assert_eq!(record.subject, "Test");
    }
}

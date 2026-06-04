//! Phishing campaign simulation for security awareness testing.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Phishing campaign.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishingCampaign {
    /// Campaign ID.
    pub campaign_id: Uuid,
    /// Campaign name.
    pub name: String,
    /// Template used.
    pub template: PhishingTemplate,
    /// Target count.
    pub target_count: usize,
    /// Emails sent.
    pub sent: usize,
    /// Emails opened.
    pub opened: usize,
    /// Links clicked.
    pub clicked: usize,
    /// Credentials submitted.
    pub submitted: usize,
    /// Reported as phishing.
    pub reported: usize,
}

/// Campaign effectiveness metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignMetrics {
    /// Open rate.
    pub open_rate: f64,
    /// Click rate.
    pub click_rate: f64,
    /// Submission rate.
    pub submission_rate: f64,
    /// Report rate.
    pub report_rate: f64,
    /// Overall risk score.
    pub risk_score: u32,
}

/// Phishing templates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PhishingTemplate {
    /// Password reset.
    PasswordReset,
    /// IT support notification.
    ItSupport,
    /// Invoice/payment.
    Invoice,
    /// Shared document.
    SharedDocument,
    /// Security alert.
    SecurityAlert,
    /// CEO/executive request.
    ExecutiveRequest,
    /// Package delivery.
    PackageDelivery,
    /// MFA reset.
    MfaReset,
}

/// Calculate campaign metrics.
pub fn calculate_metrics(campaign: &PhishingCampaign) -> CampaignMetrics {
    let total = campaign.target_count as f64;
    if total == 0.0 {
        return CampaignMetrics { open_rate: 0.0, click_rate: 0.0, submission_rate: 0.0, report_rate: 0.0, risk_score: 0 };
    }

    let open_rate = campaign.opened as f64 / total;
    let click_rate = campaign.clicked as f64 / total;
    let submission_rate = campaign.submitted as f64 / total;
    let report_rate = campaign.reported as f64 / total;

    let risk_score = ((click_rate * 40.0 + submission_rate * 50.0 + (1.0 - report_rate) * 10.0) as u32).min(100);

    CampaignMetrics { open_rate, click_rate, submission_rate, report_rate, risk_score }
}

/// Phishing indicators to teach users.
pub fn phishing_indicators() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Urgency", "Creates false sense of urgency to bypass critical thinking"),
        ("Sender mismatch", "Display name doesn't match email address"),
        ("Suspicious URL", "Hover reveals different domain than expected"),
        ("Generic greeting", "Uses 'Dear Customer' instead of your name"),
        ("Grammar errors", "Professional organizations don't send emails with typos"),
        ("Attachment", "Unexpected attachments, especially .exe, .js, .macro-enabled"),
        ("Request for credentials", "Legitimate services never ask for password via email"),
        ("Too good to be true", "Prize notifications, unexpected refunds"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_calculation() {
        let campaign = PhishingCampaign {
            campaign_id: Uuid::now_v7(), name: "Test".into(),
            template: PhishingTemplate::PasswordReset,
            target_count: 100, sent: 100, opened: 60, clicked: 20, submitted: 5, reported: 10,
        };
        let metrics = calculate_metrics(&campaign);
        assert!((metrics.open_rate - 0.6).abs() < f64::EPSILON);
        assert!((metrics.click_rate - 0.2).abs() < f64::EPSILON);
    }

    #[test]
    fn test_phishing_indicators() {
        assert!(phishing_indicators().len() >= 6);
    }
}

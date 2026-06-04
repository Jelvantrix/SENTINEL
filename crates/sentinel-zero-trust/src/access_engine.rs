//! Access decision engine — evaluate every access request against zero trust policies.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Access request to evaluate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequest {
    /// Requesting entity.
    pub subject: String,
    /// Target resource.
    pub resource: String,
    /// Requested action.
    pub action: String,
    /// Source IP.
    pub source_ip: String,
    /// Device ID.
    pub device_id: Option<String>,
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// MFA verified.
    pub mfa_verified: bool,
    /// Trust score of the subject.
    pub trust_score: f64,
    /// Risk score of the context.
    pub risk_score: f64,
}

/// Access decision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AccessDecision {
    /// Access granted.
    Allow,
    /// Access denied.
    Deny,
    /// Additional verification required.
    Challenge,
    /// Access granted but monitored.
    AllowMonitored,
}

/// Access evaluation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessEvaluation {
    /// Decision.
    pub decision: AccessDecision,
    /// Reason.
    pub reason: String,
    /// Risk factors.
    pub risk_factors: Vec<String>,
    /// Confidence.
    pub confidence: f64,
}

/// Zero Trust access policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPolicy {
    /// Minimum trust score required.
    pub min_trust_score: f64,
    /// Maximum risk score allowed.
    pub max_risk_score: f64,
    /// Require MFA.
    pub require_mfa: bool,
    /// Require known device.
    pub require_known_device: bool,
    /// Sensitive resources (require higher trust).
    pub sensitive_resources: Vec<String>,
}

impl Default for AccessPolicy {
    fn default() -> Self {
        Self {
            min_trust_score: 0.7,
            max_risk_score: 0.5,
            require_mfa: true,
            require_known_device: true,
            sensitive_resources: vec!["database".into(), "admin".into(), "secrets".into()],
        }
    }
}

/// Evaluate an access request against zero trust policy.
pub fn evaluate_access(request: &AccessRequest, policy: &AccessPolicy) -> AccessEvaluation {
    let mut risk_factors = Vec::new();
    let mut deny = false;

    if request.trust_score < policy.min_trust_score {
        risk_factors.push(format!("Low trust score: {:.2}", request.trust_score));
        deny = true;
    }
    if request.risk_score > policy.max_risk_score {
        risk_factors.push(format!("High risk score: {:.2}", request.risk_score));
        deny = true;
    }
    if policy.require_mfa && !request.mfa_verified {
        risk_factors.push("MFA not verified".into());
    }
    if policy.require_known_device && request.device_id.is_none() {
        risk_factors.push("Unknown device".into());
    }

    let is_sensitive = policy.sensitive_resources.iter()
        .any(|r| request.resource.to_lowercase().contains(r));

    let decision = if deny {
        AccessDecision::Deny
    } else if !request.mfa_verified && is_sensitive {
        AccessDecision::Challenge
    } else if !risk_factors.is_empty() {
        AccessDecision::AllowMonitored
    } else {
        AccessDecision::Allow
    };

    let reason = match &decision {
        AccessDecision::Allow => "All trust requirements met".into(),
        AccessDecision::Deny => format!("Trust requirements not met: {}", risk_factors.join(", ")),
        AccessDecision::Challenge => "Additional verification needed for sensitive resource".into(),
        AccessDecision::AllowMonitored => format!("Access granted with monitoring: {}", risk_factors.join(", ")),
    };

    AccessEvaluation { decision, reason, risk_factors, confidence: 0.9 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allow_access() {
        let request = AccessRequest {
            subject: "admin".into(), resource: "file".into(), action: "read".into(),
            source_ip: "10.0.0.1".into(), device_id: Some("dev1".into()),
            timestamp: Utc::now(), mfa_verified: true, trust_score: 0.9, risk_score: 0.1,
        };
        let eval = evaluate_access(&request, &AccessPolicy::default());
        assert_eq!(eval.decision, AccessDecision::Allow);
    }

    #[test]
    fn test_deny_low_trust() {
        let request = AccessRequest {
            subject: "user".into(), resource: "file".into(), action: "read".into(),
            source_ip: "10.0.0.1".into(), device_id: Some("dev1".into()),
            timestamp: Utc::now(), mfa_verified: true, trust_score: 0.3, risk_score: 0.1,
        };
        let eval = evaluate_access(&request, &AccessPolicy::default());
        assert_eq!(eval.decision, AccessDecision::Deny);
    }

    #[test]
    fn test_challenge_sensitive() {
        let request = AccessRequest {
            subject: "user".into(), resource: "database-prod".into(), action: "read".into(),
            source_ip: "10.0.0.1".into(), device_id: Some("dev1".into()),
            timestamp: Utc::now(), mfa_verified: false, trust_score: 0.8, risk_score: 0.2,
        };
        let eval = evaluate_access(&request, &AccessPolicy::default());
        assert_eq!(eval.decision, AccessDecision::Challenge);
    }
}

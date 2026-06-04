//! Certificate intelligence — TLS certificate analysis and anomaly detection.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateProfile {
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub key_type: String,
    pub key_size: u32,
    pub signature_algorithm: String,
    pub serial_number: String,
    pub is_self_signed: bool,
    pub is_ca: bool,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertAnomalyIndicator {
    pub anomaly_type: CertAnomalyType,
    pub description: String,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CertAnomalyType {
    SelfSigned, ShortValidity, WeakAlgorithm, WeakKey, MismatchedUsage, ExpiringSoon, Expired,
}

pub struct CertificateIntelligence;

impl CertificateIntelligence {
    pub fn new() -> Self { Self }

    pub fn detect_suspicious(&self, cert: &CertificateProfile) -> Vec<CertAnomalyIndicator> {
        let mut anomalies = Vec::new();

        if cert.is_self_signed {
            anomalies.push(CertAnomalyIndicator {
                anomaly_type: CertAnomalyType::SelfSigned,
                description: "Self-signed certificate — potential C2 or MITM".to_string(),
                confidence: 0.5,
            });
        }

        let validity_days = (cert.not_after - cert.not_before).num_days();
        if validity_days < 30 {
            anomalies.push(CertAnomalyIndicator {
                anomaly_type: CertAnomalyType::ShortValidity,
                description: format!("Unusually short validity period: {} days", validity_days),
                confidence: 0.6,
            });
        }

        if cert.signature_algorithm.contains("sha1") || cert.signature_algorithm.contains("md5") {
            anomalies.push(CertAnomalyIndicator {
                anomaly_type: CertAnomalyType::WeakAlgorithm,
                description: format!("Weak signature algorithm: {}", cert.signature_algorithm),
                confidence: 0.7,
            });
        }

        if cert.key_type == "RSA" && cert.key_size < 2048 {
            anomalies.push(CertAnomalyIndicator {
                anomaly_type: CertAnomalyType::WeakKey,
                description: format!("Weak RSA key size: {} bits", cert.key_size),
                confidence: 0.8,
            });
        }

        if cert.not_after < Utc::now() {
            anomalies.push(CertAnomalyIndicator {
                anomaly_type: CertAnomalyType::Expired,
                description: "Certificate has expired".to_string(),
                confidence: 0.9,
            });
        }

        anomalies
    }
}

impl Default for CertificateIntelligence {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_self_signed() {
        let ci = CertificateIntelligence::new();
        let cert = CertificateProfile {
            subject: "CN=evil.com".to_string(),
            issuer: "CN=evil.com".to_string(),
            sans: vec!["evil.com".to_string()],
            not_before: Utc::now() - chrono::Duration::days(1),
            not_after: Utc::now() + chrono::Duration::days(10),
            key_type: "RSA".to_string(),
            key_size: 1024,
            signature_algorithm: "sha1WithRSAEncryption".to_string(),
            serial_number: "1".to_string(),
            is_self_signed: true, is_ca: false,
            fingerprint_sha256: "abc".to_string(),
        };
        let anomalies = ci.detect_suspicious(&cert);
        assert!(anomalies.len() >= 3); // self-signed + weak algo + weak key + short validity
    }
}

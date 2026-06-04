//! Encrypted traffic analysis — detect threats without decryption using metadata patterns.

use serde::{Deserialize, Serialize};

/// TLS connection metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsMetadata {
    /// Server Name Indication.
    pub sni: Option<String>,
    /// TLS version.
    pub tls_version: String,
    /// Cipher suite.
    pub cipher_suite: String,
    /// JA3 fingerprint.
    pub ja3: String,
    /// Certificate subject.
    pub cert_subject: Option<String>,
    /// Certificate issuer.
    pub cert_issuer: Option<String>,
    /// Certificate is self-signed.
    pub self_signed: bool,
    /// Certificate validity days remaining.
    pub cert_days_remaining: Option<i32>,
}

/// Encrypted traffic anomaly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EncryptedAnomaly {
    /// Self-signed certificate.
    SelfSignedCert,
    /// Expired certificate.
    ExpiredCert,
    /// Known malware JA3 fingerprint.
    MalwareJa3,
    /// DGA-like domain name.
    DgaDomain,
    /// Unusual TLS version.
    OldTlsVersion,
    /// Certificate mismatch.
    CertMismatch,
    /// High volume encrypted traffic to single dest.
    HighVolumeEncrypted,
    /// Beaconing pattern in encrypted traffic.
    EncryptedBeaconing,
}

/// Known malicious JA3 fingerprints.
pub fn known_malware_ja3() -> Vec<(&'static str, &'static str)> {
    vec![
        ("e7d705a3286e19ea42f587b344ee6865", "Emotet"),
        ("51c64c77e60f3980eea90869b68c58a8", "Trickbot"),
        ("6734f37431670b3ab4292b8f60f29984", "Cobalt Strike"),
        ("72a589da586844d7f0818ce684948eea", "Metasploit"),
        ("a0e9f5d64349fb13191bc781f81f42e1", "CobaltStrike HTTPS"),
    ]
}

/// Analyze encrypted traffic metadata for anomalies.
pub fn analyze_tls(metadata: &TlsMetadata) -> Vec<EncryptedAnomaly> {
    let mut anomalies = Vec::new();

    if metadata.self_signed { anomalies.push(EncryptedAnomaly::SelfSignedCert); }
    if metadata.cert_days_remaining.map(|d| d < 0).unwrap_or(false) { anomalies.push(EncryptedAnomaly::ExpiredCert); }
    if metadata.tls_version.contains("1.0") || metadata.tls_version.contains("1.1") { anomalies.push(EncryptedAnomaly::OldTlsVersion); }
    if known_malware_ja3().iter().any(|(hash, _)| *hash == metadata.ja3) { anomalies.push(EncryptedAnomaly::MalwareJa3); }
    if let Some(sni) = &metadata.sni {
        if looks_like_dga(sni) { anomalies.push(EncryptedAnomaly::DgaDomain); }
    }

    anomalies
}

fn looks_like_dga(domain: &str) -> bool {
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.is_empty() { return false; }
    let name = parts[0];
    if name.len() > 20 { return true; }
    let consonant_ratio = name.chars().filter(|c| !"aeiou".contains(*c) && c.is_alphabetic()).count() as f64 / name.len().max(1) as f64;
    consonant_ratio > 0.8 && name.len() > 8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_signed_detection() {
        let meta = TlsMetadata {
            sni: Some("example.com".into()), tls_version: "1.3".into(),
            cipher_suite: "TLS_AES_256_GCM_SHA384".into(), ja3: "abc".into(),
            cert_subject: None, cert_issuer: None, self_signed: true,
            cert_days_remaining: Some(30),
        };
        let anomalies = analyze_tls(&meta);
        assert!(anomalies.contains(&EncryptedAnomaly::SelfSignedCert));
    }

    #[test]
    fn test_malware_ja3() {
        let meta = TlsMetadata {
            sni: None, tls_version: "1.2".into(), cipher_suite: "".into(),
            ja3: "6734f37431670b3ab4292b8f60f29984".into(),
            cert_subject: None, cert_issuer: None, self_signed: false,
            cert_days_remaining: None,
        };
        let anomalies = analyze_tls(&meta);
        assert!(anomalies.contains(&EncryptedAnomaly::MalwareJa3));
    }

    #[test]
    fn test_dga_detection() {
        assert!(looks_like_dga("xkjhqwrtbnmcvzxp.com"));
        assert!(!looks_like_dga("google.com"));
    }
}

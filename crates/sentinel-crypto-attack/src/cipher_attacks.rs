//! Cipher vulnerability analysis — padding oracle, bit flipping, downgrade attacks.

use serde::{Deserialize, Serialize};

/// Cipher attack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherAttack {
    /// Attack name.
    pub name: String,
    /// Affected cipher/mode.
    pub affected: String,
    /// Description.
    pub description: String,
    /// Countermeasure.
    pub countermeasure: String,
    /// Difficulty.
    pub difficulty: u8,
}

/// Known cipher attacks.
pub fn cipher_attack_catalog() -> Vec<CipherAttack> {
    vec![
        CipherAttack { name: "Padding Oracle".into(), affected: "CBC mode with PKCS#7".into(), description: "Decrypt ciphertext by manipulating padding and observing error responses".into(), countermeasure: "Use authenticated encryption (GCM), constant-time padding checks".into(), difficulty: 5 },
        CipherAttack { name: "CBC Bit Flipping".into(), affected: "CBC mode".into(), description: "Modify ciphertext bits to control plaintext of next block".into(), countermeasure: "Use authenticated encryption, HMAC-then-encrypt".into(), difficulty: 4 },
        CipherAttack { name: "ECB Penguin".into(), affected: "ECB mode".into(), description: "Identical plaintext blocks produce identical ciphertext — reveals patterns".into(), countermeasure: "Never use ECB mode for anything".into(), difficulty: 2 },
        CipherAttack { name: "BEAST".into(), affected: "TLS 1.0 CBC".into(), description: "Chosen-plaintext attack on TLS 1.0 CBC".into(), countermeasure: "Use TLS 1.2+ or RC4 (deprecated)".into(), difficulty: 7 },
        CipherAttack { name: "POODLE".into(), affected: "SSLv3 CBC".into(), description: "Padding oracle on SSLv3".into(), countermeasure: "Disable SSLv3".into(), difficulty: 4 },
        CipherAttack { name: "CRIME/BREACH".into(), affected: "TLS with compression".into(), description: "Side-channel via compression ratio changes".into(), countermeasure: "Disable TLS compression".into(), difficulty: 6 },
        CipherAttack { name: "Sweet32".into(), affected: "64-bit block ciphers (3DES, Blowfish)".into(), description: "Birthday attack after 2^32 blocks".into(), countermeasure: "Use AES (128-bit blocks)".into(), difficulty: 6 },
        CipherAttack { name: "DROWN".into(), affected: "SSLv2".into(), description: "Decrypt TLS using SSLv2 as oracle".into(), countermeasure: "Disable SSLv2, don't share keys".into(), difficulty: 7 },
    ]
}

/// TLS version security assessment.
pub fn assess_tls_version(version: &str) -> (u8, &'static str) {
    match version {
        "SSLv2" => (10, "Critically insecure — must disable immediately"),
        "SSLv3" => (10, "Broken (POODLE) — must disable"),
        "TLSv1.0" => (8, "Deprecated — BEAST, no modern cipher suites"),
        "TLSv1.1" => (6, "Deprecated — limited cipher suite support"),
        "TLSv1.2" => (2, "Secure with proper cipher suites"),
        "TLSv1.3" => (0, "Current standard — excellent security"),
        _ => (5, "Unknown TLS version"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cipher_attacks() {
        assert!(cipher_attack_catalog().len() >= 7);
    }

    #[test]
    fn test_tls_assessment() {
        let (risk, _) = assess_tls_version("SSLv3");
        assert_eq!(risk, 10);
        let (risk, _) = assess_tls_version("TLSv1.3");
        assert_eq!(risk, 0);
    }
}

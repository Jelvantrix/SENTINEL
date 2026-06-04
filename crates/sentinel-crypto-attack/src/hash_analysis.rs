//! Hash identification and analysis.

use serde::{Deserialize, Serialize};

/// Hash type identification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum HashType {
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
    /// NTLM.
    Ntlm,
    /// NTLMv2.
    Ntlmv2,
    /// Bcrypt.
    Bcrypt,
    /// Argon2.
    Argon2,
    /// MySQL.
    Mysql,
    /// Unix shadow (SHA-512).
    UnixSha512,
    /// Unix shadow (SHA-256).
    UnixSha256,
    /// Unknown.
    Unknown,
}

/// Identify hash type by length and format.
pub fn identify_hash(hash: &str) -> HashType {
    let trimmed = hash.trim();

    if trimmed.starts_with("$2a$") || trimmed.starts_with("$2b$") || trimmed.starts_with("$2y$") {
        return HashType::Bcrypt;
    }
    if trimmed.starts_with("$argon2") {
        return HashType::Argon2;
    }
    if trimmed.starts_with("$6$") {
        return HashType::UnixSha512;
    }
    if trimmed.starts_with("$5$") {
        return HashType::UnixSha256;
    }
    if trimmed.starts_with("*") && trimmed.len() == 41 {
        return HashType::Mysql;
    }

    let hex_only = trimmed.chars().all(|c| c.is_ascii_hexdigit());
    if hex_only {
        match trimmed.len() {
            32 => return HashType::Md5,
            40 => return HashType::Sha1,
            64 => return HashType::Sha256,
            128 => return HashType::Sha512,
            _ => {}
        }
    }

    HashType::Unknown
}

/// Weak hash algorithms that should not be used.
pub fn weak_algorithms() -> Vec<(&'static str, &'static str)> {
    vec![
        ("MD5", "Collision attacks found — not collision-resistant"),
        ("SHA-1", "Collision demonstrated (SHAttered) — deprecated"),
        ("DES", "56-bit key — brute-forceable in hours"),
        ("RC4", "Statistical biases — broken for TLS"),
        ("MD4", "Broken — collisions trivial to find"),
        ("NTLM", "Based on MD4 — pass-the-hash attacks"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identify_md5() {
        assert_eq!(identify_hash("d41d8cd98f00b204e9800998ecf8427e"), HashType::Md5);
    }

    #[test]
    fn test_identify_sha256() {
        assert_eq!(identify_hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), HashType::Sha256);
    }

    #[test]
    fn test_identify_bcrypt() {
        assert_eq!(identify_hash("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"), HashType::Bcrypt);
    }

    #[test]
    fn test_weak_algorithms() {
        assert!(weak_algorithms().len() >= 5);
    }
}

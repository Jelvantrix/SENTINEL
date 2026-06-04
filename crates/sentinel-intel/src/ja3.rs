//! JA3/JA3S TLS fingerprinting for connection profiling.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsClientHello {
    pub tls_version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub elliptic_curves: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsServerHello {
    pub tls_version: u16,
    pub cipher_suite: u16,
    pub extensions: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ja3Profile {
    pub ja3_hash: String,
    pub ja3_string: String,
    pub label: Option<String>,
    pub known_application: Option<String>,
}

pub struct TlsFingerprintEngine {
    known_ja3: HashMap<String, Ja3Profile>,
}

impl TlsFingerprintEngine {
    pub fn new() -> Self { Self { known_ja3: HashMap::new() } }

    pub fn compute_ja3(&self, hello: &TlsClientHello) -> String {
        let ja3_str = format!(
            "{},{},{},{},{}",
            hello.tls_version,
            hello.cipher_suites.iter().map(|c| c.to_string()).collect::<Vec<_>>().join("-"),
            hello.extensions.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("-"),
            hello.elliptic_curves.iter().map(|c| c.to_string()).collect::<Vec<_>>().join("-"),
            hello.ec_point_formats.iter().map(|f| f.to_string()).collect::<Vec<_>>().join("-"),
        );
        let mut hasher = Sha256::new();
        hasher.update(ja3_str.as_bytes());
        format!("{:x}", hasher.finalize())[..32].to_string()
    }

    pub fn compute_ja3s(&self, hello: &TlsServerHello) -> String {
        let ja3s_str = format!(
            "{},{},{}",
            hello.tls_version, hello.cipher_suite,
            hello.extensions.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("-"),
        );
        let mut hasher = Sha256::new();
        hasher.update(ja3s_str.as_bytes());
        format!("{:x}", hasher.finalize())[..32].to_string()
    }

    pub fn add_known_ja3(&mut self, hash: String, profile: Ja3Profile) {
        self.known_ja3.insert(hash, profile);
    }

    pub fn match_ja3(&self, ja3_hash: &str) -> Option<&Ja3Profile> {
        self.known_ja3.get(ja3_hash)
    }
}

impl Default for TlsFingerprintEngine {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_ja3() {
        let engine = TlsFingerprintEngine::new();
        let hello = TlsClientHello {
            tls_version: 0x0303,
            cipher_suites: vec![0xc02c, 0xc02b, 0x009f],
            extensions: vec![0x0000, 0x000a],
            elliptic_curves: vec![0x001d, 0x0017],
            ec_point_formats: vec![0x00],
        };
        let hash = engine.compute_ja3(&hello);
        assert_eq!(hash.len(), 32);
    }
}

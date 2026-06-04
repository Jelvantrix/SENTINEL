use serde::{Deserialize, Serialize};

/// Encryption layer wrapping data through the circuit
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionLayer {
    pub algorithm: String,
    pub key_exchange: String,
    pub key_size_bits: u32,
    pub nonce_size_bits: u32,
    pub forward_secrecy: bool,
}

/// Multi-layer encryption stack
#[derive(Debug, Clone)]
pub struct EncryptionStack {
    pub layers: Vec<EncryptionLayer>,
}

impl EncryptionStack {
    /// Build encryption stack for the given number of layers
    pub fn build(layer_count: usize) -> Self {
        let algorithms = vec![
            ("AES-256-GCM", "X25519", 256, 96),
            ("ChaCha20-Poly1305", "X25519", 256, 96),
            ("AES-256-GCM", "X448", 256, 96),
            ("Camellia-256-GCM", "X25519", 256, 96),
            ("AES-256-CTR + HMAC-SHA512", "X25519", 256, 128),
        ];

        let layers = algorithms
            .into_iter()
            .take(layer_count)
            .map(|(algo, kex, key_size, nonce_size)| EncryptionLayer {
                algorithm: algo.to_string(),
                key_exchange: kex.to_string(),
                key_size_bits: key_size,
                nonce_size_bits: nonce_size,
                forward_secrecy: true,
            })
            .collect();

        Self { layers }
    }

    pub fn total_key_bits(&self) -> u32 {
        self.layers.iter().map(|l| l.key_size_bits).sum()
    }
}

/// Encrypt data with multi-layer onion encryption (simulated)
pub fn onion_encrypt(data: &[u8], layers: usize) -> Vec<u8> {
    let mut result = data.to_vec();
    for i in 0..layers {
        let marker = format!("[LAYER-{}]", i);
        let mut wrapped = marker.into_bytes();
        wrapped.extend_from_slice(&result);
        result = wrapped;
    }
    result
}

/// Decrypt multi-layer onion encryption (simulated)
pub fn onion_decrypt(data: &[u8], layers: usize) -> Vec<u8> {
    let mut result = data.to_vec();
    for i in (0..layers).rev() {
        let marker = format!("[LAYER-{}]", i);
        let marker_bytes = marker.as_bytes();
        if result.starts_with(marker_bytes) {
            result = result[marker_bytes.len()..].to_vec();
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encryption_stack() {
        let stack = EncryptionStack::build(3);
        assert_eq!(stack.layers.len(), 3);
        assert!(stack.total_key_bits() >= 768);
        assert!(stack.layers.iter().all(|l| l.forward_secrecy));
    }

    #[test]
    fn test_onion_encrypt_decrypt() {
        let data = b"secret message";
        let encrypted = onion_encrypt(data, 3);
        assert_ne!(&encrypted, data);
        let decrypted = onion_decrypt(&encrypted, 3);
        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_five_layer_encryption() {
        let stack = EncryptionStack::build(5);
        assert_eq!(stack.layers.len(), 5);
        assert!(stack.total_key_bits() >= 1280);
    }
}
